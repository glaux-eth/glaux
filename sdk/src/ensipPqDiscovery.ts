// SPDX-License-Identifier: MIT
/// <reference lib="dom" />

/**
 * ENSIP-5 post-quantum discovery: the `pq.*` text records, the authenticated single-blob CCIP-Read envelope and the
 * mandatory cross-check against on-chain state.
 *
 * ENS name control is not post-quantum safe, so every record and every gateway answer is an untrusted hint. Only
 * `verifyAgainstOnchainState` gives a usable result, and its values come from the on-chain state supplied by the
 * caller. Every other outcome throws a `DiscoveryError` with a stable `code`.
 *
 * The wire formats and error codes match `scripts/tools/ensip_pq_discovery.py`. The envelope is Encrypt-then-MAC: a
 * SHA-256 counter keystream and HMAC-SHA256 under separate subkeys, with
 * `AAD = domain || chainId (uint64) || account (20) || len(pqRoot) (uint16) || pqRoot (32 or 40) || ensNode (32)`.
 */

import { hmac } from "@noble/hashes/hmac";
import { sha256 } from "@noble/hashes/sha256";

import {
  type Address, type Hex, type Hex32, type UintLike,
  bytesEqual, bytesToHex, bytesToUint, concatBytes, hexToBytes, isBytes, uintToBytes, utf8ToBytes,
} from "./bytes.js";

const envelopeMagic = utf8ToBytes("GPQD");
export const ENVELOPE_MAGIC = envelopeMagic.slice();
export const ENVELOPE_VERSION = 1;
/** Envelope flag of an application-defined payload. */
export const FLAG_GENERIC = 0x00;
/** Envelope flag of a single-blob CCIP-Read payload. */
export const FLAG_CCIP_SINGLE_BLOB = 0x01;
/** magic (4) || version (1) || flags (1) || nonce (16) || ciphertext length (4). */
export const HEADER_LEN = 26;
export const TAG_LEN = 32;
export const MAX_CIPHERTEXT_LEN = 65536;
export const MAX_AAD_LEN = 65536;
/** Largest accepted chain ID or timestamp, exact in every JSON implementation (EIP-2294, RFC 7493). */
export const MAX_SAFE_UINT: number = Number.MAX_SAFE_INTEGER;
export const SINGLE_BLOB_SCHEMA = "ensip5-pq-single-blob/v1";

const aadDomain = utf8ToBytes("glaux.ensip5.pq-discovery.aad.v1");
const encKeyDomain = utf8ToBytes("glaux.ensip5.enc.v1");
const macKeyDomain = utf8ToBytes("glaux.ensip5.mac.v1");
const tagDomain = utf8ToBytes("glaux.ensip5.tag.v1");
export const AAD_DOMAIN = aadDomain.slice();
export const ENC_KEY_DOMAIN = encKeyDomain.slice();
export const MAC_KEY_DOMAIN = macKeyDomain.slice();
export const TAG_DOMAIN = tagDomain.slice();

export type PqSchemeTag = "slh-dsa-sha2-128s:v1" | "erc8569-quorum:0xcf61b5e4" | "leansphincs-160:v1";

export interface PqSchemeMeta {
  readonly rootBytes: 32 | 40;
  readonly securityBits: number;
  readonly family: string;
}

/** The only values accepted in `pq.scheme`, with the exact length of their `pq.root`. */
export const SUPPORTED_PQ_SCHEMES: Readonly<Record<PqSchemeTag, PqSchemeMeta>> = /* @__PURE__ */ Object.freeze({
  "slh-dsa-sha2-128s:v1": Object.freeze({ rootBytes: 32, securityBits: 128, family: "slh-dsa" }),
  "erc8569-quorum:0xcf61b5e4": Object.freeze({ rootBytes: 32, securityBits: 128, family: "erc8569-quorum" }),
  "leansphincs-160:v1": Object.freeze({ rootBytes: 40, securityBits: 160, family: "leansphincs" }),
});

/** Scheme names, alone or followed by `:` or `-`, that are refused with `SCHEME_DOWNGRADE`. */
export const CLASSICAL_DOWNGRADE_PREFIXES: readonly string[] = /* @__PURE__ */ Object.freeze([
  "ecdsa", "secp256k1", "p256", "p-256", "webauthn", "ed25519", "rsa", "dkim", "bls", "none", "plain",
]);

/** Stable identifiers of the refusals. */
export type DiscoveryErrorCode =
  | "ACCOUNT_MISMATCH"
  | "CCIP_BLOB_EXPIRED"
  | "CCIP_BLOB_HASH_MISMATCH"
  | "CCIP_BLOB_REQUIRED"
  | "CHAIN_ID_MISMATCH"
  | "ENS_NAME_EXPIRED"
  | "ENS_NAME_TRANSFERRED"
  | "ENS_NODE_MISMATCH"
  | "FLAGS_MISMATCH"
  | "GUARDIAN_TOPOLOGY_LEAK"
  | "INVALID_AAD"
  | "INVALID_ADDRESS"
  | "INVALID_BYTES32"
  | "INVALID_CCIP_BLOB"
  | "INVALID_CCIP_RESPONSE"
  | "INVALID_CHAIN_ID"
  | "INVALID_FLAGS"
  | "INVALID_GATEWAY_URL"
  | "INVALID_JSON_VALUE"
  | "INVALID_KEY"
  | "INVALID_NONCE"
  | "INVALID_PLAINTEXT"
  | "INVALID_PQ_ROOT"
  | "INVALID_RECORDS"
  | "INVALID_RECOVERY_HINT"
  | "INVALID_RECOVERY_RECORD"
  | "INVALID_SCHEMA"
  | "INVALID_SCHEME"
  | "INVALID_TIMESTAMP"
  | "INVALID_TYPE"
  | "MALFORMED_ENVELOPE"
  | "MALFORMED_PAYLOAD"
  | "MISSING_CCIP_BLOB"
  | "MISSING_CCIP_KEY"
  | "MISSING_PQ_ROOT"
  | "MISSING_SCHEME"
  | "MISSING_TIMESTAMP"
  | "PQ_ROOT_MISMATCH"
  | "RANDOMNESS_UNAVAILABLE"
  | "RECOVERY_CHAIN_MISMATCH"
  | "RECOVERY_MISSING_IN_ENS"
  | "RECOVERY_MODULE_MISMATCH"
  | "RECOVERY_UNEXPECTED"
  | "SCHEME_DOWNGRADE"
  | "SCHEME_MISMATCH"
  | "TAG_VERIFICATION_FAILED"
  | "UNBOUND_CCIP_BLOB"
  | "UNSUPPORTED_PQ_RECORD"
  | "UNSUPPORTED_SCHEME"
  | "UNSUPPORTED_VERSION"
  | "ZERO_ADDRESS"
  | "ZERO_BYTES32"
  | "ZERO_PQ_ROOT";

/** Base class of every refusal. Compare `code` when an error may cross from one build of the package to the other. */
export class DiscoveryError extends Error {
  readonly code: DiscoveryErrorCode;
  /** The message without its code prefix. */
  readonly detail: string;

  constructor(code: DiscoveryErrorCode, message: string) {
    super(`${code}: ${message}`);
    this.name = "DiscoveryError";
    this.code = code;
    this.detail = message;
  }
}

/** A record, hint, gateway URL or response that would publish guardian addresses or the quorum structure. */
export class GuardianTopologyLeakError extends DiscoveryError {
  constructor(message: string) {
    super("GUARDIAN_TOPOLOGY_LEAK", message);
    this.name = "GuardianTopologyLeakError";
  }
}

/** An envelope that does not parse or authenticate, or an authenticated payload that is malformed. */
export class EnvelopeAuthError extends DiscoveryError {
  constructor(code: DiscoveryErrorCode, message: string) {
    super(code, message);
    this.name = "EnvelopeAuthError";
  }
}

/** Discovery data that differs from the authoritative on-chain state. */
export class OnChainMismatchError extends DiscoveryError {
  constructor(code: DiscoveryErrorCode, message: string) {
    super(code, message);
    this.name = "OnChainMismatchError";
  }
}

/** ENS text records by key. Keys outside `pq.*` are ignored unless they name guardians. */
export type Ensip5Records = Readonly<Record<string, string | null | undefined>>;
export type EnsipRecoveryKind = "none" | "eip155" | "ccip_blob";

/** Validated and normalized `pq.*` records. They stay untrusted until `verifyAgainstOnchainState` accepts them. */
export interface ParsedEnsip5Records {
  readonly scheme: PqSchemeTag;
  readonly pqRoot: Hex;
  readonly rootBytesLen: 32 | 40;
  readonly recoveryKind: EnsipRecoveryKind;
  readonly recoveryRaw: string | null;
  readonly recoveryChainId: number | null;
  readonly recoveryAddress: Address | null;
  readonly recoveryBlobSha256: Hex32 | null;
  readonly ccipBlobHex: Hex | null;
}

/** Authoritative state read by the caller from independently verified RPC answers or state proofs. */
export interface OnChainAccountState {
  readonly chainId: UintLike;
  readonly accountAddress: string;
  /** EIP-137 namehash of the name. */
  readonly ensNode: string;
  readonly ensOwner: string;
  readonly pqRoot: string;
  readonly pqScheme: string;
  readonly verifierAddress: string;
  readonly recoveryModule?: string | null | undefined;
  /** Chain of the recovery module. Defaults to `chainId`. */
  readonly recoveryChainId?: UintLike | null | undefined;
  /** Owner recorded when the name was first trusted. A different `ensOwner` is refused. */
  readonly ensExpectedOwner?: string | null | undefined;
  readonly ensExpired?: boolean | undefined;
  /** SHA-256 of the only acceptable CCIP blob. When set, the records must supply that blob. */
  readonly allowedCcipBlobHash?: string | null | undefined;
}

export interface SealEnvelopeOptions {
  /** 16 bytes, never reused under one key. Omit it to draw a random nonce. */
  readonly nonce?: Uint8Array | null | undefined;
  readonly flags?: number | undefined;
}

export interface OpenEnvelopeOptions {
  readonly expectedFlags?: number | null | undefined;
}

export interface OpenedEnvelope {
  readonly plaintext: Uint8Array;
  readonly flags: number;
}

/** Opaque recovery data. At most one address may appear anywhere in it, and no field may name guardians. */
export type RecoveryHint = Readonly<Record<string, unknown>>;

export interface CcipSingleBlobParams {
  readonly chainId: UintLike;
  readonly accountAddress: string;
  readonly pqRoot: string;
  readonly ensNode: string;
  readonly scheme: string;
  readonly recoveryHint: RecoveryHint;
  /** 16 bytes, never reused under one key. Omit it to draw a random nonce. */
  readonly nonce?: Uint8Array | null | undefined;
  /** Unix seconds. */
  readonly issuedAt?: number | undefined;
  /** Unix seconds. Zero means no expiry. */
  readonly expiresAt?: number | undefined;
}

export interface CcipSingleBlobPayload {
  readonly schema: typeof SINGLE_BLOB_SCHEMA;
  readonly chainId: number;
  readonly account: string;
  readonly pqRoot: string;
  readonly ensNode: string;
  readonly scheme: PqSchemeTag;
  readonly issuedAt?: number;
  readonly expiresAt?: number;
  readonly recoveryHint: RecoveryHint;
}

/** A gateway answer. Any other field is refused as a topology leak. */
export interface CcipReadResponse {
  readonly blobHex: string;
  readonly blobCount: number;
  readonly gatewayUrl?: string | null;
}

export interface CcipReadExpectations {
  readonly expectedChainId: UintLike;
  readonly expectedAccount: string;
  readonly expectedPqRoot: string;
  readonly expectedEnsNode: string;
  readonly expectedScheme: string;
  /** Unix seconds. Required for a blob that expires. */
  readonly now?: number | null | undefined;
}

export interface VerifyOnchainOptions {
  /** 32-byte shared key. Required when the records reference a CCIP blob. */
  readonly ccipEnvelopeKey?: Uint8Array | null | undefined;
  readonly ccipGatewayUrl?: string | null | undefined;
  /** Unix seconds. Required for a blob that expires. */
  readonly now?: number | null | undefined;
}

/** Accepted cross-check. Account values come from on-chain state. Recovery mode describes the checked records. */
export interface OnchainVerification {
  readonly verified: true;
  readonly authoritativeSource: "onchain_state";
  readonly ensDiscoveryTrusted: false;
  readonly chainId: number;
  readonly account: Address;
  readonly ensNode: Hex32;
  readonly scheme: PqSchemeTag;
  readonly pqRoot: Hex;
  readonly verifier: Address;
  readonly recoveryMode: EnsipRecoveryKind;
  readonly recoveryModule: Address | null;
  readonly ccipVerified: boolean;
}

const ALLOWED_PQ_RECORD_KEYS: readonly string[] = ["pq.scheme", "pq.root", "pq.recovery", "pq.ccip_blob"];
const ALLOWED_CCIP_RESPONSE_KEYS: readonly string[] = ["blobCount", "blobHex", "gatewayUrl"];
const ALLOWED_CCIP_PAYLOAD_KEYS: readonly string[] = [
  "schema", "chainId", "account", "pqRoot", "ensNode", "scheme", "issuedAt", "expiresAt", "recoveryHint",
];

const STRICT_HEX_RE = /^0x[0-9a-fA-F]+$/;
const BARE_ADDRESS_RE = /^0[xX][0-9a-fA-F]{40}$/;
const ANY_ADDRESS_RE = /(?<![0-9a-fA-F])0[xX][0-9a-fA-F]{40}(?=[^0-9a-fA-F]|$|0[xX])/g;
const HEX_40PLUS_RE = /[0-9a-fA-F]{40,}/;
const CAIP10_EIP155_RE = /^eip155:([1-9][0-9]*):(0x[0-9a-fA-F]{40})$/;
const CCIP_BLOB_REF_RE = /^ccip-blob:v1:sha256=(0x[0-9a-fA-F]{64})$/;
const HOSTNAME_RE = /^[a-zA-Z0-9](?:[a-zA-Z0-9.-]*[a-zA-Z0-9])?$/;
const DIGITS_ONLY_RE = /^[0-9]+$/;
const IPV4_NUMBER_RE = /^(?:[0-9]+|0x[0-9a-f]*)$/i;
const IPV4_OCTET_RE = /^(?:0|[1-9][0-9]{0,2})$/;
const URL_REWRITTEN_PATH_CHARS_RE = /["<>^`]/;

// Python's case-insensitive matching folds U+0130 and U+0131 to "i", U+017F to "s" and U+212A to "k". JavaScript's
// does not, so the patterns list them: a homoglyph must not carry guardian metadata past one implementation.
const TOPOLOGY_WORDS = "guard[i\\u0130\\u0131]an|[s\\u017f][i\\u0130\\u0131]gner|member";
const QUORUM_WORDS = `${TOPOLOGY_WORDS}|quorum_l[i\\u0130\\u0131][s\\u017f]t|thre[s\\u017f]hold`;
// Python also counts U+001C to U+001F and U+0085 as whitespace. JavaScript also counts U+FEFF. Both sets are refused.
const SPACE = "[\\s\\x1c-\\x1f\\x85]";
const FORBIDDEN_RECORD_KEY_RE = new RegExp(QUORUM_WORDS, "i");
const FORBIDDEN_TOPOLOGY_RE = new RegExp(`${QUORUM_WORDS}|ma[i\\u0130\\u0131]lto:|[@\\[\\]{},]|${SPACE}`, "i");
const FORBIDDEN_GATEWAY_PATH_RE = new RegExp(
  `${QUORUM_WORDS}|loo[k\\u212a]up|addre[s\\u017f][s\\u017f]|[i\\u0130\\u0131]ndex|\\{|\\}|%7b|%7d`, "i",
);
const EDGE_SPACE_RE = new RegExp(`^${SPACE}|${SPACE}$`);
const LEADING_SPACE_RE = new RegExp(`^${SPACE}+`);

type ErrorClass = new (code: DiscoveryErrorCode, message: string) => DiscoveryError;

/** Own properties only: a polluted prototype must not supply a record, a response field or a state field. */
function own<T extends object, K extends keyof T>(value: T, name: K): T[K] | undefined;
function own(value: object, name: string): unknown;
function own(value: object, name: PropertyKey): unknown {
  return Object.hasOwn(value, name) ? (value as Readonly<Record<PropertyKey, unknown>>)[name] : undefined;
}

function isObject(value: unknown): value is object {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function requireStr(value: unknown, name: string): string {
  if (typeof value !== "string") {
    throw new DiscoveryError("INVALID_TYPE", `${name} must be a string`);
  }
  return value;
}

function requireChainId(value: unknown, name: string): number {
  if (typeof value === "bigint") {
    if (value <= 0n || value > BigInt(MAX_SAFE_UINT)) {
      throw new DiscoveryError("INVALID_CHAIN_ID", `${name} out of safe EIP-2294 integer range`);
    }
    return Number(value);
  }
  if (typeof value !== "number" || !Number.isSafeInteger(value) || value <= 0) {
    throw new DiscoveryError("INVALID_CHAIN_ID", `${name} must be a positive safe integer`);
  }
  return value;
}

function requireTimestamp(
  value: unknown, name: string, ErrorCls: ErrorClass = DiscoveryError, code: DiscoveryErrorCode = "INVALID_TIMESTAMP",
): number {
  if (typeof value !== "number" || !Number.isSafeInteger(value) || value < 0) {
    throw new ErrorCls(code, `${name} must be a non-negative safe integer`);
  }
  return value;
}

/** Fixed-length nonzero hex in either letter case, normalized to lowercase. */
function parseFixedHex(
  value: unknown, length: number, name: string, zeroCode: DiscoveryErrorCode, invalidCode: DiscoveryErrorCode,
): { readonly hex: Hex; readonly bytes: Uint8Array } {
  const raw = requireStr(value, name);
  if (raw.length !== 2 + length * 2 || !STRICT_HEX_RE.test(raw)) {
    throw new DiscoveryError(invalidCode, `${name} must be 0x-prefixed ${length}-byte hex`);
  }
  const hex = raw.toLowerCase() as Hex;
  const bytes = hexToBytes(hex, name);
  if (bytes.every((byte) => byte === 0)) {
    throw new DiscoveryError(zeroCode, `${name} must not be all-zero`);
  }
  return { hex, bytes };
}

function parseAddress(value: unknown, name: string) {
  return parseFixedHex(value, 20, name, "ZERO_ADDRESS", "INVALID_ADDRESS");
}

function parseBytes32(value: unknown, name: string) {
  return parseFixedHex(value, 32, name, "ZERO_BYTES32", "INVALID_BYTES32");
}

function parsePqRoot(value: unknown, length: number, name: string) {
  return parseFixedHex(value, length, name, "ZERO_PQ_ROOT", "INVALID_PQ_ROOT");
}

/** Case-insensitive comparison with a normalized value, without an early exit on the first difference. */
function constantTimeTextEqual(value: unknown, normalized: string): boolean {
  if (typeof value !== "string" || (normalized.startsWith("0x") && !value.startsWith("0x"))) {
    return false;
  }
  const text = value.toLowerCase();
  if (text.length !== normalized.length) {
    return false;
  }
  let difference = 0;
  for (let index = 0; index < text.length; index++) {
    difference |= text.charCodeAt(index) ^ normalized.charCodeAt(index);
  }
  return difference === 0;
}

function validateScheme(value: unknown, name = "pq.scheme"): PqSchemeTag {
  const raw = requireStr(value, name);
  if (raw === "" || EDGE_SPACE_RE.test(raw)) {
    throw new DiscoveryError("INVALID_SCHEME", `${name} must be non-empty without whitespace`);
  }
  const lower = raw.toLowerCase();
  for (const prefix of CLASSICAL_DOWNGRADE_PREFIXES) {
    if (lower === prefix || lower.startsWith(`${prefix}:`) || lower.startsWith(`${prefix}-`)) {
      throw new DiscoveryError("SCHEME_DOWNGRADE", `${name} specifies classical or downgraded scheme '${raw}'`);
    }
  }
  if (!Object.hasOwn(SUPPORTED_PQ_SCHEMES, raw)) {
    throw new DiscoveryError("UNSUPPORTED_SCHEME", `Unsupported PQ scheme '${raw}'`);
  }
  return raw as PqSchemeTag;
}

function parsePqRootForScheme(value: unknown, scheme: PqSchemeTag, name = "pq.root") {
  return parsePqRoot(value, SUPPORTED_PQ_SCHEMES[scheme].rootBytes, name);
}

function countAddresses(text: string): number {
  return text.match(ANY_ADDRESS_RE)?.length ?? 0;
}

function checkNoGuardianTopologyLeak(recovery: string): void {
  if (countAddresses(recovery) >= 2) {
    throw new GuardianTopologyLeakError("pq.recovery contains multiple addresses (plaintext guardian list forbidden)");
  }
  if (BARE_ADDRESS_RE.test(recovery)) {
    throw new GuardianTopologyLeakError(
      "pq.recovery must not be a bare address; use eip155:<chainId>:<module> or ccip-blob:v1",
    );
  }
  const lower = recovery.toLowerCase();
  if (lower.includes("://") || lower.includes("http:") || lower.includes("https:")) {
    throw new GuardianTopologyLeakError(
      "pq.recovery must not embed direct lookup URLs; use ccip-blob:v1:sha256=<digest>",
    );
  }
  if (FORBIDDEN_TOPOLOGY_RE.test(recovery)) {
    throw new GuardianTopologyLeakError("pq.recovery contains forbidden guardian-topology metadata or list syntax");
  }
}

/** Python orders keys by code point, JavaScript by UTF-16 unit. They differ above U+FFFF. */
function compareByCodePoint(left: string, right: string): number {
  const a = Array.from(left, (char) => char.codePointAt(0) as number);
  const b = Array.from(right, (char) => char.codePointAt(0) as number);
  const shared = Math.min(a.length, b.length);
  for (let index = 0; index < shared; index++) {
    const difference = (a[index] as number) - (b[index] as number);
    if (difference !== 0) {
      return difference;
    }
  }
  return a.length - b.length;
}

/** ASCII JSON text of a string. DEL is escaped too, as Python's `ensure_ascii` does. */
function jsonText(value: string): string {
  let out = "";
  const quoted = JSON.stringify(value);
  for (let index = 0; index < quoted.length; index++) {
    const code = quoted.charCodeAt(index);
    out += code >= 0x7f ? `\\u${code.toString(16).padStart(4, "0")}` : quoted.charAt(index);
  }
  return out;
}

/** `json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True)` of an integer-only JSON value. */
function canonicalJson(value: unknown): string {
  if (value === null) {
    return "null";
  }
  if (typeof value === "boolean") {
    return value ? "true" : "false";
  }
  if (typeof value === "string") {
    return jsonText(value);
  }
  if (typeof value === "number") {
    if (!Number.isSafeInteger(value)) {
      throw new DiscoveryError("INVALID_JSON_VALUE", "non-integer or unsafe number forbidden in canonical JSON");
    }
    return String(value); // "0" for negative zero
  }
  if (Array.isArray(value)) {
    const items = Array.from({ length: value.length }, (_, index) => canonicalJson(own(value, index)));
    return `[${items.join(",")}]`;
  }
  // A Map, a Date or a byte array would otherwise lose its contents silently.
  if (isObject(value) && Object.prototype.toString.call(value) === "[object Object]") {
    const members = Object.keys(value).sort(compareByCodePoint);
    return `{${members.map((name) => `${jsonText(name)}:${canonicalJson(own(value, name))}`).join(",")}}`;
  }
  throw new DiscoveryError("INVALID_JSON_VALUE", `unsupported canonical JSON value type: ${typeof value}`);
}

/** Count the addresses in a hint. Two addresses anywhere, keys included, make a guardian list. */
function scanHint(node: unknown): number {
  let total = 0;
  if (typeof node === "string") {
    total = countAddresses(node);
  } else if (Array.isArray(node)) {
    for (let index = 0; index < node.length; index++) {
      total += scanHint(own(node, index));
    }
  } else if (typeof node === "object" && node !== null) {
    for (const [name, value] of Object.entries(node)) {
      if (FORBIDDEN_RECORD_KEY_RE.test(name)) {
        throw new GuardianTopologyLeakError(`recoveryHint field '${name}' leaks guardian-topology metadata`);
      }
      total += countAddresses(name) + scanHint(value);
    }
  }
  if (total >= 2) {
    throw new GuardianTopologyLeakError("recoveryHint embeds multiple addresses (guardian list forbidden)");
  }
  return total;
}

function validateRecoveryHint(
  value: unknown, ErrorCls: ErrorClass = DiscoveryError, code: DiscoveryErrorCode = "INVALID_RECOVERY_HINT",
): Record<string, unknown> {
  if (!isObject(value)) {
    throw new ErrorCls(code, "recoveryHint must be a JSON object");
  }
  const hint: Record<string, unknown> = { ...value };
  scanHint(hint);
  const recoveryModule = own(hint, "recoveryModule");
  if (recoveryModule !== undefined && recoveryModule !== null) {
    hint.recoveryModule = parseAddress(recoveryModule, "recoveryHint.recoveryModule").hex;
  }
  const recoveryChainId = own(hint, "recoveryChainId");
  if (recoveryChainId !== undefined && recoveryChainId !== null) {
    hint.recoveryChainId = requireChainId(recoveryChainId, "recoveryHint.recoveryChainId");
  }
  return hint;
}

function sha256Hex(bytes: Uint8Array): Hex32 {
  return bytesToHex(sha256(bytes));
}

function readUint32(bytes: Uint8Array, offset: number): number {
  return Number(bytesToUint(bytes.subarray(offset, offset + 4)));
}

function parseCcipBlobRecord(value: unknown, commitment: Hex32 | null): Hex {
  const text = requireStr(value, "pq.ccip_blob");
  if (text.length < 2 + (HEADER_LEN + 1 + TAG_LEN) * 2 || text.length % 2 !== 0 || !STRICT_HEX_RE.test(text)) {
    throw new DiscoveryError("INVALID_CCIP_BLOB", "pq.ccip_blob must be a valid 0x-prefixed envelope");
  }
  const blob = hexToBytes(text.toLowerCase(), "pq.ccip_blob");
  if (
    !bytesEqual(blob.subarray(0, 4), envelopeMagic) || blob[4] !== ENVELOPE_VERSION ||
    blob[5] !== FLAG_CCIP_SINGLE_BLOB
  ) {
    throw new DiscoveryError("INVALID_CCIP_BLOB", "pq.ccip_blob has invalid CCIP single-blob header");
  }
  const ciphertextLength = readUint32(blob, 22);
  if (
    ciphertextLength < 1 || ciphertextLength > MAX_CIPHERTEXT_LEN ||
    blob.length !== HEADER_LEN + ciphertextLength + TAG_LEN
  ) {
    throw new DiscoveryError("INVALID_CCIP_BLOB", "pq.ccip_blob envelope length mismatch");
  }
  if (commitment === null) {
    throw new DiscoveryError("UNBOUND_CCIP_BLOB", "pq.ccip_blob requires pq.recovery=ccip-blob:v1:sha256=<digest>");
  }
  if (!constantTimeTextEqual(sha256Hex(blob), commitment)) {
    throw new DiscoveryError("CCIP_BLOB_HASH_MISMATCH", "pq.ccip_blob digest does not match pq.recovery commitment");
  }
  return bytesToHex(blob);
}

/** Validate the ENSIP-5 `pq.*` text records of a name. The result is an untrusted hint. */
export function parseEnsip5Records(records: Ensip5Records): ParsedEnsip5Records {
  if (!isObject(records)) {
    throw new DiscoveryError("INVALID_RECORDS", "records must be an object");
  }
  for (const name of Object.keys(records)) {
    if (FORBIDDEN_RECORD_KEY_RE.test(name)) {
      throw new GuardianTopologyLeakError(`ENSIP-5 record key '${name}' leaks guardian-topology metadata`);
    }
    const canonical = name.replace(LEADING_SPACE_RE, "").toLowerCase();
    if (canonical.startsWith("pq.") && !ALLOWED_PQ_RECORD_KEYS.includes(name)) {
      throw new DiscoveryError("UNSUPPORTED_PQ_RECORD", `Unsupported or non-canonical ENSIP-5 PQ record '${name}'`);
    }
  }
  if (!Object.hasOwn(records, "pq.scheme")) {
    throw new DiscoveryError("MISSING_SCHEME", "Missing required ENSIP-5 record 'pq.scheme'");
  }
  if (!Object.hasOwn(records, "pq.root")) {
    throw new DiscoveryError("MISSING_PQ_ROOT", "Missing required ENSIP-5 record 'pq.root'");
  }

  const scheme = validateScheme(records["pq.scheme"]);
  const pqRoot = parsePqRootForScheme(records["pq.root"], scheme).hex;

  let recoveryKind: EnsipRecoveryKind = "none";
  let recoveryRaw: string | null = null;
  let recoveryChainId: number | null = null;
  let recoveryAddress: Address | null = null;
  let recoveryBlobSha256: Hex32 | null = null;

  const recovery = own(records, "pq.recovery");
  if (recovery !== undefined && recovery !== null && recovery !== "") {
    const text = requireStr(recovery, "pq.recovery");
    checkNoGuardianTopologyLeak(text);
    const caip10 = CAIP10_EIP155_RE.exec(text);
    const blobRef = CCIP_BLOB_REF_RE.exec(text);
    if (caip10 !== null) {
      const digits = caip10[1] as string;
      if (digits.length > 16) {
        throw new DiscoveryError("INVALID_CHAIN_ID", "pq.recovery.chainId out of safe EIP-2294 integer range");
      }
      recoveryKind = "eip155";
      recoveryChainId = requireChainId(BigInt(digits), "pq.recovery.chainId");
      recoveryAddress = parseAddress(caip10[2], "pq.recovery.address").hex;
      recoveryRaw = `eip155:${recoveryChainId}:${recoveryAddress}`;
    } else if (blobRef !== null) {
      recoveryKind = "ccip_blob";
      recoveryBlobSha256 = parseBytes32(blobRef[1], "pq.recovery.sha256").hex;
      recoveryRaw = `ccip-blob:v1:sha256=${recoveryBlobSha256}`;
    } else {
      throw new DiscoveryError(
        "INVALID_RECOVERY_RECORD", "pq.recovery must be eip155:<chainId>:<addr> or ccip-blob:v1:sha256=<bytes32>",
      );
    }
  }

  const blob = own(records, "pq.ccip_blob");
  const ccipBlobHex =
    blob === undefined || blob === null || blob === "" ? null : parseCcipBlobRecord(blob, recoveryBlobSha256);

  return Object.freeze({
    scheme, pqRoot, rootBytesLen: SUPPORTED_PQ_SCHEMES[scheme].rootBytes,
    recoveryKind, recoveryRaw, recoveryChainId, recoveryAddress, recoveryBlobSha256, ccipBlobHex,
  });
}

/** Associated data that binds an envelope to one chain, account, PQ root and ENS node. */
export function buildAad(chainId: UintLike, accountAddress: string, pqRoot: string, ensNode: string): Uint8Array {
  const chain = requireChainId(chainId, "chainId");
  const account = parseAddress(accountAddress, "accountAddress").bytes;
  const rootText = requireStr(pqRoot, "pqRoot");
  if (rootText.length !== 66 && rootText.length !== 82) {
    throw new DiscoveryError("INVALID_PQ_ROOT", "pqRoot must be 32-byte or 40-byte 0x hex");
  }
  const root = parsePqRoot(rootText, (rootText.length - 2) / 2, "pqRoot").bytes;
  const node = parseBytes32(ensNode, "ensNode").bytes;
  return concatBytes(aadDomain, uintToBytes(chain, 8), account, uintToBytes(root.length, 2), root, node);
}

function deriveSubkeys(sharedKey: Uint8Array, nonce: Uint8Array) {
  return {
    encKey: hmac(sha256, sharedKey, concatBytes(encKeyDomain, nonce)),
    macKey: hmac(sha256, sharedKey, concatBytes(macKeyDomain, nonce)),
  };
}

/** XOR with the keystream `SHA-256(encKey || nonce || uint32 counter)`. */
function sha256CtrXor(encKey: Uint8Array, nonce: Uint8Array, data: Uint8Array): Uint8Array {
  const out = new Uint8Array(data.length);
  for (let offset = 0; offset < data.length; offset += 32) {
    const block = sha256(concatBytes(encKey, nonce, uintToBytes(offset / 32, 4)));
    const end = Math.min(offset + 32, data.length);
    for (let index = offset; index < end; index++) {
      out[index] = (data[index] as number) ^ (block[index - offset] as number);
    }
  }
  return out;
}

function computeTag(macKey: Uint8Array, aad: Uint8Array, header: Uint8Array, ciphertext: Uint8Array): Uint8Array {
  return hmac(sha256, macKey, concatBytes(tagDomain, uintToBytes(aad.length, 4), aad, header, ciphertext));
}

function requireSharedKey(value: unknown): Uint8Array {
  if (!isBytes(value) || value.length !== 32) {
    throw new EnvelopeAuthError("INVALID_KEY", "sharedKey must be a 32-byte Uint8Array");
  }
  return value;
}

function requireAad(value: unknown): Uint8Array {
  if (!isBytes(value) || value.length < 1 || value.length > MAX_AAD_LEN) {
    throw new EnvelopeAuthError("INVALID_AAD", "aad length must be in 1..65536 bytes");
  }
  return value;
}

function randomNonce(): Uint8Array {
  if (!globalThis.crypto?.getRandomValues) {
    throw new EnvelopeAuthError("RANDOMNESS_UNAVAILABLE", "system randomness is unavailable");
  }
  return globalThis.crypto.getRandomValues(new Uint8Array(16));
}

/** Encrypt then authenticate `plaintext`: `header (26) || ciphertext || tag (32)`. */
export function sealEnvelope(
  sharedKey: Uint8Array, plaintext: Uint8Array, aad: Uint8Array, options: SealEnvelopeOptions = {},
): Uint8Array {
  const nonce = own(options, "nonce") ?? null;
  const suppliedFlags = own(options, "flags");
  const flags = suppliedFlags === undefined ? FLAG_GENERIC : suppliedFlags;
  requireSharedKey(sharedKey);
  if (!isBytes(plaintext) || plaintext.length < 1 || plaintext.length > MAX_CIPHERTEXT_LEN) {
    throw new EnvelopeAuthError("INVALID_PLAINTEXT", "plaintext length must be in 1..65536 bytes");
  }
  requireAad(aad);
  if (flags !== FLAG_GENERIC && flags !== FLAG_CCIP_SINGLE_BLOB) {
    throw new EnvelopeAuthError("INVALID_FLAGS", `unsupported envelope flags: ${String(flags)}`);
  }
  if (nonce !== null && (!isBytes(nonce) || nonce.length !== 16)) {
    throw new EnvelopeAuthError("INVALID_NONCE", "nonce must be a 16-byte Uint8Array");
  }
  const nonceBytes = nonce ?? randomNonce();
  const { encKey, macKey } = deriveSubkeys(sharedKey, nonceBytes);
  const header = concatBytes(
    envelopeMagic, Uint8Array.of(ENVELOPE_VERSION, flags), nonceBytes, uintToBytes(plaintext.length, 4),
  );
  const ciphertext = sha256CtrXor(encKey, nonceBytes, plaintext);
  return concatBytes(header, ciphertext, computeTag(macKey, aad, header, ciphertext));
}

/** Authenticate an envelope in constant time, then decrypt it. Nothing is decrypted when the tag does not match. */
export function openEnvelope(
  sharedKey: Uint8Array, envelope: Uint8Array, aad: Uint8Array, options: OpenEnvelopeOptions = {},
): OpenedEnvelope {
  const expectedFlags = own(options, "expectedFlags") ?? null;
  requireSharedKey(sharedKey);
  if (!isBytes(envelope) || envelope.length < HEADER_LEN + 1 + TAG_LEN) {
    throw new EnvelopeAuthError("MALFORMED_ENVELOPE", "envelope is too short");
  }
  requireAad(aad);
  if (!bytesEqual(envelope.subarray(0, 4), envelopeMagic)) {
    throw new EnvelopeAuthError("MALFORMED_ENVELOPE", "invalid envelope magic");
  }
  const version = envelope[4] as number;
  if (version !== ENVELOPE_VERSION) {
    throw new EnvelopeAuthError("UNSUPPORTED_VERSION", `unsupported envelope version ${version}`);
  }
  const flags = envelope[5] as number;
  if (flags !== FLAG_GENERIC && flags !== FLAG_CCIP_SINGLE_BLOB) {
    throw new EnvelopeAuthError("INVALID_FLAGS", `unsupported envelope flags ${flags}`);
  }
  if (expectedFlags !== null && flags !== expectedFlags) {
    throw new EnvelopeAuthError("FLAGS_MISMATCH", `expected flags ${String(expectedFlags)}, got ${flags}`);
  }
  const ciphertextLength = readUint32(envelope, 22);
  if (ciphertextLength < 1 || ciphertextLength > MAX_CIPHERTEXT_LEN) {
    throw new EnvelopeAuthError("MALFORMED_ENVELOPE", "ciphertext length out of bounds");
  }
  if (envelope.length !== HEADER_LEN + ciphertextLength + TAG_LEN) {
    throw new EnvelopeAuthError("MALFORMED_ENVELOPE", "envelope length does not match header");
  }

  const nonce = envelope.subarray(6, 22);
  const header = envelope.subarray(0, HEADER_LEN);
  const ciphertext = envelope.subarray(HEADER_LEN, HEADER_LEN + ciphertextLength);
  const { encKey, macKey } = deriveSubkeys(sharedKey, nonce);
  if (!bytesEqual(computeTag(macKey, aad, header, ciphertext), envelope.subarray(HEADER_LEN + ciphertextLength))) {
    throw new EnvelopeAuthError("TAG_VERIFICATION_FAILED", "AEAD tag or AAD mismatch");
  }
  return { plaintext: sha256CtrXor(encKey, nonce, ciphertext), flags };
}

/** UTF-8 text of `bytes`, keeping a byte order mark. Throws on an invalid sequence. */
function decodeUtf8(bytes: Uint8Array): string {
  return new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(bytes);
}

function invalidGateway(message: string): DiscoveryError {
  return new DiscoveryError("INVALID_GATEWAY_URL", `CCIP-Read gateway ${message}`);
}

/** Percent-decode an ASCII path exactly once. */
function percentDecodeStrict(path: string): string {
  const bytes: number[] = [];
  for (let index = 0; index < path.length; index++) {
    if (path.charAt(index) !== "%") {
      bytes.push(path.charCodeAt(index));
      continue;
    }
    const pair = path.slice(index + 1, index + 3);
    if (!/^[0-9a-fA-F]{2}$/.test(pair)) {
      throw invalidGateway("path has malformed percent-encoding");
    }
    bytes.push(Number.parseInt(pair, 16));
    index += 2;
  }
  let decoded: string;
  try {
    decoded = decodeUtf8(Uint8Array.from(bytes));
  } catch {
    throw invalidGateway("path has invalid UTF-8 percent-encoding");
  }
  for (let index = 0; index < decoded.length; index++) {
    const code = decoded.charCodeAt(index);
    if (code <= 0x1f || code === 0x7f) {
      throw invalidGateway("path contains an encoded control character");
    }
  }
  if (decoded.includes("%")) {
    throw new GuardianTopologyLeakError("Double-encoded CCIP-Read gateway path is forbidden");
  }
  return decoded;
}

/** The host and path that a client would request must be the ones checked here. */
function checkNoUrlRewrite(raw: string, path: string): void {
  let parsed: URL;
  try {
    parsed = new URL(raw);
  } catch {
    throw invalidGateway("URL is malformed");
  }
  if (parsed.protocol !== "https:" || parsed.username !== "" || parsed.password !== "") {
    throw invalidGateway("must use https:// without credentials");
  }
  if (parsed.hostname.includes("..") || !HOSTNAME_RE.test(parsed.hostname)) {
    throw invalidGateway("has invalid hostname");
  }
  if (parsed.pathname !== (path === "" ? "/" : path)) {
    throw invalidGateway("path normalization mismatch");
  }
}

/**
 * Accept only an opaque HTTPS endpoint that serves one blob. Reject queries, fragments, credentials, addresses,
 * digests and per-guardian hosts or path segments. Returns the URL unchanged.
 */
export function validateCcipGatewayUrl(url: string): string {
  const raw = requireStr(url, "gatewayUrl");
  if (!/^[\x21-\x7e]+$/.test(raw)) {
    throw invalidGateway("URL contains invalid characters");
  }
  if (raw.includes("\\") || /%5c/i.test(raw)) {
    throw invalidGateway("URL must not contain backslashes");
  }
  if (!raw.toLowerCase().startsWith("https://")) {
    throw invalidGateway("must use https://");
  }
  const rest = raw.slice(8);
  const authorityEnd = rest.search(/[/?#]/);
  const authority = authorityEnd === -1 ? rest : rest.slice(0, authorityEnd);
  if (authority.includes("@")) {
    throw invalidGateway("must not include credentials");
  }
  const colon = authority.indexOf(":");
  const host = colon === -1 ? authority : authority.slice(0, colon);
  if (host.includes("..") || !HOSTNAME_RE.test(host)) {
    throw invalidGateway("has invalid hostname");
  }
  const labels = host.split(".");
  // Browsers interpret numeric final labels as IPv4. Accept only canonical dotted decimal in that case.
  if (
    IPV4_NUMBER_RE.test(labels.at(-1) as string) &&
    (labels.length !== 4 || !labels.every((label) => IPV4_OCTET_RE.test(label) && Number(label) <= 255))
  ) {
    throw invalidGateway("has invalid or non-canonical IPv4 hostname");
  }
  const port = colon === -1 ? "" : authority.slice(colon + 1);
  if (port !== "" && (!DIGITS_ONLY_RE.test(port) || Number(port) < 1 || Number(port) > 65535)) {
    throw invalidGateway("has invalid port");
  }
  if (raw.includes("?") || raw.includes("#")) {
    throw new GuardianTopologyLeakError("CCIP-Read gateway URL must not contain query parameters or fragments");
  }
  if (FORBIDDEN_RECORD_KEY_RE.test(host) || HEX_40PLUS_RE.test(host)) {
    throw new GuardianTopologyLeakError("CCIP-Read gateway hostname leaks per-guardian lookup structure");
  }

  const path = authorityEnd === -1 ? "" : rest.slice(authorityEnd);
  const decoded = percentDecodeStrict(path);
  if (decoded.includes("\\")) {
    throw invalidGateway("path must not contain backslashes");
  }
  if (decoded.includes("?") || decoded.includes("#")) {
    throw new GuardianTopologyLeakError("CCIP-Read gateway path must not encode query or fragment delimiters");
  }
  if ([...path.split("/"), ...decoded.split("/")].some((segment) => segment === "." || segment === "..")) {
    throw invalidGateway("path must not contain dot segments");
  }
  if (FORBIDDEN_GATEWAY_PATH_RE.test(path) || FORBIDDEN_GATEWAY_PATH_RE.test(decoded)) {
    throw new GuardianTopologyLeakError("CCIP-Read gateway path leaks per-guardian lookup structure");
  }
  if (HEX_40PLUS_RE.test(path) || HEX_40PLUS_RE.test(decoded)) {
    throw new GuardianTopologyLeakError(
      "CCIP-Read gateway path must not embed raw guardian/account addresses or digests",
    );
  }
  if (decoded.split("/").some((segment) => DIGITS_ONLY_RE.test(segment))) {
    throw new GuardianTopologyLeakError("CCIP-Read gateway path must not include numeric per-guardian index segments");
  }
  if (URL_REWRITTEN_PATH_CHARS_RE.test(path)) {
    throw invalidGateway("path normalization mismatch");
  }
  checkNoUrlRewrite(raw, path);
  return raw;
}

/** Seal one CCIP-Read blob bound to a chain, account, PQ root and ENS node. */
export function sealCcipSingleBlob(sharedKey: Uint8Array, params: CcipSingleBlobParams): Uint8Array {
  const nonce = own(params, "nonce") ?? null;
  const scheme = validateScheme(own(params, "scheme"));
  const account = parseAddress(own(params, "accountAddress"), "accountAddress").hex;
  const pqRoot = parsePqRootForScheme(own(params, "pqRoot"), scheme).hex;
  const ensNode = parseBytes32(own(params, "ensNode"), "ensNode").hex;
  const chainId = requireChainId(own(params, "chainId"), "chainId");
  const rawIssuedAt = own(params, "issuedAt");
  const rawExpiresAt = own(params, "expiresAt");
  const issuedAt = requireTimestamp(rawIssuedAt === undefined ? 0 : rawIssuedAt, "issuedAt");
  const expiresAt = requireTimestamp(rawExpiresAt === undefined ? 0 : rawExpiresAt, "expiresAt");
  if (expiresAt > 0 && expiresAt <= issuedAt) {
    throw new DiscoveryError("INVALID_TIMESTAMP", "expiresAt must be greater than issuedAt");
  }
  const payload: CcipSingleBlobPayload = {
    schema: SINGLE_BLOB_SCHEMA, chainId, account, pqRoot, ensNode, scheme, issuedAt, expiresAt,
    recoveryHint: validateRecoveryHint(own(params, "recoveryHint")),
  };
  return sealEnvelope(
    sharedKey, utf8ToBytes(canonicalJson(payload)), buildAad(chainId, account, pqRoot, ensNode),
    { nonce, flags: FLAG_CCIP_SINGLE_BLOB },
  );
}

function decodeBlobHex(blobHex: string, name: string): Uint8Array {
  if (blobHex.length < 4 || blobHex.length % 2 !== 0 || !STRICT_HEX_RE.test(blobHex)) {
    throw new EnvelopeAuthError("MALFORMED_ENVELOPE", `${name} must be 0x-prefixed even-length hex`);
  }
  return hexToBytes(blobHex.toLowerCase(), name);
}

/** Authenticate a gateway answer and check every bound field and the expiry of its payload. */
export function verifyCcipReadResponse(
  response: CcipReadResponse, sharedKey: Uint8Array, expectations: CcipReadExpectations,
): CcipSingleBlobPayload {
  if (!isObject(response)) {
    throw new DiscoveryError("INVALID_CCIP_RESPONSE", "CCIP-Read response must be an object");
  }
  if (Object.hasOwn(response, "blobs") || Object.hasOwn(response, "guardians")) {
    throw new GuardianTopologyLeakError(
      "CCIP-Read response must be a single opaque blob (no guardian arrays or multi-blobs)",
    );
  }
  for (const name of Object.keys(response)) {
    if (!ALLOWED_CCIP_RESPONSE_KEYS.includes(name)) {
      throw new GuardianTopologyLeakError(`CCIP-Read response contains forbidden unencrypted field '${name}'`);
    }
  }
  if (own(response, "blobCount") !== 1) {
    throw new GuardianTopologyLeakError("CCIP-Read response blobCount must be integer 1");
  }
  const rawNow = own(expectations, "now");
  const now = rawNow == null ? null : requireTimestamp(rawNow, "now");
  const gatewayUrl = own(response, "gatewayUrl");
  if (gatewayUrl !== undefined && gatewayUrl !== null) {
    validateCcipGatewayUrl(gatewayUrl as string);
  }
  const blob = decodeBlobHex(requireStr(own(response, "blobHex"), "blobHex"), "blobHex");

  const scheme = validateScheme(own(expectations, "expectedScheme"));
  const account = parseAddress(own(expectations, "expectedAccount"), "expectedAccount").hex;
  const pqRoot = parsePqRootForScheme(own(expectations, "expectedPqRoot"), scheme).hex;
  const ensNode = parseBytes32(own(expectations, "expectedEnsNode"), "expectedEnsNode").hex;
  const chainId = requireChainId(own(expectations, "expectedChainId"), "expectedChainId");
  const { plaintext } = openEnvelope(
    sharedKey, blob, buildAad(chainId, account, pqRoot, ensNode), { expectedFlags: FLAG_CCIP_SINGLE_BLOB },
  );

  let decoded: unknown;
  try {
    decoded = JSON.parse(decodeUtf8(plaintext));
  } catch {
    throw new EnvelopeAuthError("MALFORMED_PAYLOAD", "decrypted CCIP blob is not valid UTF-8 JSON");
  }
  if (!isObject(decoded) || own(decoded, "schema") !== SINGLE_BLOB_SCHEMA) {
    throw new EnvelopeAuthError("INVALID_SCHEMA", "unexpected CCIP single-blob schema");
  }
  const payload: object = decoded;
  for (const name of Object.keys(payload)) {
    if (FORBIDDEN_RECORD_KEY_RE.test(name)) {
      throw new GuardianTopologyLeakError(`CCIP payload field '${name}' leaks guardian-topology metadata`);
    }
    if (!ALLOWED_CCIP_PAYLOAD_KEYS.includes(name)) {
      throw new EnvelopeAuthError("MALFORMED_PAYLOAD", `CCIP payload contains unexpected field '${name}'`);
    }
  }
  const payloadChainId = own(payload, "chainId");
  if (typeof payloadChainId !== "number" || !Number.isSafeInteger(payloadChainId)) {
    throw new EnvelopeAuthError("MALFORMED_PAYLOAD", "CCIP payload chainId must be an integer");
  }
  if (payloadChainId !== chainId) {
    throw new OnChainMismatchError("CHAIN_ID_MISMATCH", "CCIP payload chainId mismatch");
  }
  if (!constantTimeTextEqual(own(payload, "account"), account)) {
    throw new OnChainMismatchError("ACCOUNT_MISMATCH", "CCIP payload account mismatch");
  }
  if (!constantTimeTextEqual(own(payload, "pqRoot"), pqRoot)) {
    throw new OnChainMismatchError("PQ_ROOT_MISMATCH", "CCIP payload pqRoot mismatch");
  }
  if (!constantTimeTextEqual(own(payload, "ensNode"), ensNode)) {
    throw new OnChainMismatchError("ENS_NODE_MISMATCH", "CCIP payload ensNode mismatch");
  }
  if (own(payload, "scheme") !== scheme) {
    throw new OnChainMismatchError("SCHEME_MISMATCH", "CCIP payload scheme mismatch");
  }

  // An absent timestamp means zero. An explicit null is malformed.
  const timestamp = (name: string) => requireTimestamp(
    Object.hasOwn(payload, name) ? own(payload, name) : 0, name, EnvelopeAuthError, "MALFORMED_PAYLOAD",
  );
  const issuedAt = timestamp("issuedAt");
  const expiresAt = timestamp("expiresAt");
  if (expiresAt > 0) {
    if (expiresAt <= issuedAt) {
      throw new EnvelopeAuthError("MALFORMED_PAYLOAD", "expiresAt must be greater than issuedAt");
    }
    if (now === null) {
      throw new OnChainMismatchError(
        "MISSING_TIMESTAMP", "now timestamp is required to verify expiring CCIP single-blob",
      );
    }
    if (now >= expiresAt) {
      throw new OnChainMismatchError("CCIP_BLOB_EXPIRED", "CCIP single-blob discovery hint expired");
    }
  }
  const recoveryHint = validateRecoveryHint(own(payload, "recoveryHint"), EnvelopeAuthError, "MALFORMED_PAYLOAD");
  return { ...payload, recoveryHint } as CcipSingleBlobPayload;
}

function isRecoveryKind(value: unknown): value is EnsipRecoveryKind {
  return value === "none" || value === "eip155" || value === "ccip_blob";
}

/**
 * Cross-check untrusted discovery data against authoritative on-chain state.
 *
 * A spoofed, stale, downgraded, expired, transferred, wrong-chain or stripped record throws, even when the resolver and
 * the gateway are both under an attacker's control. The caller must read `onchainState` from an independent source.
 */
export function verifyAgainstOnchainState(
  parsedEns: ParsedEnsip5Records, onchainState: OnChainAccountState, options: VerifyOnchainOptions = {},
): OnchainVerification {
  if (!isObject(parsedEns)) {
    throw new DiscoveryError("INVALID_TYPE", "parsedEns must be an object");
  }
  if (!isObject(onchainState)) {
    throw new DiscoveryError("INVALID_TYPE", "onchainState must be an object");
  }

  // 1. The authoritative state itself, ENS expiry and ENS owner continuity.
  const chainId = requireChainId(own(onchainState, "chainId"), "onchain.chainId");
  const account = parseAddress(own(onchainState, "accountAddress"), "onchain.accountAddress").hex;
  const ensNode = parseBytes32(own(onchainState, "ensNode"), "onchain.ensNode").hex;
  const ensOwner = parseAddress(own(onchainState, "ensOwner"), "onchain.ensOwner").hex;
  const verifier = parseAddress(own(onchainState, "verifierAddress"), "onchain.verifierAddress").hex;
  const scheme = validateScheme(own(onchainState, "pqScheme"), "onchain.pqScheme");
  const pqRoot = parsePqRootForScheme(own(onchainState, "pqRoot"), scheme, "onchain.pqRoot").hex;

  const rawExpired = own(onchainState, "ensExpired");
  const ensExpired = rawExpired === undefined ? false : rawExpired;
  if (typeof ensExpired !== "boolean") {
    throw new DiscoveryError("INVALID_TYPE", "onchain.ensExpired must be a boolean");
  }
  if (ensExpired) {
    throw new OnChainMismatchError("ENS_NAME_EXPIRED", "ENS name is expired; discovery rejected");
  }
  const rawExpectedOwner = own(onchainState, "ensExpectedOwner") ?? null;
  if (rawExpectedOwner !== null) {
    const expectedOwner = parseAddress(rawExpectedOwner, "onchain.ensExpectedOwner").hex;
    if (!constantTimeTextEqual(ensOwner, expectedOwner)) {
      throw new OnChainMismatchError(
        "ENS_NAME_TRANSFERRED", "ENS name owner changed; refusing stale or hijacked discovery records",
      );
    }
  }
  const rawModule = own(onchainState, "recoveryModule") ?? null;
  const recoveryModule = rawModule === null ? null : parseAddress(rawModule, "onchain.recoveryModule").hex;
  const rawRecoveryChainId = own(onchainState, "recoveryChainId") ?? null;
  const recoveryChainId =
    rawRecoveryChainId === null ? chainId : requireChainId(rawRecoveryChainId, "onchain.recoveryChainId");
  const rawBlobHash = own(onchainState, "allowedCcipBlobHash") ?? null;
  const pinnedBlobHash = rawBlobHash === null ? null : parseBytes32(rawBlobHash, "onchain.allowedCcipBlobHash").hex;
  const now = own(options, "now") ?? null;
  if (now !== null) {
    requireTimestamp(now, "now");
  }

  // 2. The parsed records again, since the caller may have built the object directly.
  const recoveryKind = own(parsedEns, "recoveryKind");
  if (!isRecoveryKind(recoveryKind)) {
    throw new DiscoveryError("INVALID_RECOVERY_RECORD", `Invalid recoveryKind '${String(recoveryKind)}'`);
  }
  const ensScheme = validateScheme(own(parsedEns, "scheme"));
  const ensRoot = parsePqRootForScheme(own(parsedEns, "pqRoot"), ensScheme).hex;

  // 3. Scheme, root and the pinned blob, which a rewritten or stripped pq.recovery must not bypass.
  if (ensScheme !== scheme) {
    throw new OnChainMismatchError("SCHEME_MISMATCH", `ENS pq.scheme '${ensScheme}' != on-chain '${scheme}'`);
  }
  if (!constantTimeTextEqual(ensRoot, pqRoot)) {
    throw new OnChainMismatchError(
      "PQ_ROOT_MISMATCH", "ENS pq.root does not match authoritative on-chain pqRoot commitment",
    );
  }
  if (pinnedBlobHash !== null && recoveryKind !== "ccip_blob") {
    throw new OnChainMismatchError(
      "CCIP_BLOB_REQUIRED", "On-chain state pins allowedCcipBlobHash; ENS must supply matching ccip-blob",
    );
  }
  const rawBlobHex: unknown = own(parsedEns, "ccipBlobHex");
  if (recoveryKind !== "ccip_blob" && rawBlobHex != null && rawBlobHex !== "") {
    throw new DiscoveryError("UNBOUND_CCIP_BLOB", "pq.ccip_blob requires pq.recovery=ccip-blob:v1:sha256=<digest>");
  }

  // 4. The recovery binding.
  if (recoveryKind === "eip155") {
    if (recoveryModule === null) {
      throw new OnChainMismatchError(
        "RECOVERY_UNEXPECTED", "ENS specifies pq.recovery module but on-chain account has no recovery module",
      );
    }
    const ensChainId = requireChainId(own(parsedEns, "recoveryChainId"), "parsedEns.recoveryChainId");
    if (ensChainId !== recoveryChainId) {
      throw new OnChainMismatchError(
        "RECOVERY_CHAIN_MISMATCH", `ENS recovery chainId ${ensChainId} != on-chain ${recoveryChainId}`,
      );
    }
    if (!constantTimeTextEqual(own(parsedEns, "recoveryAddress"), recoveryModule)) {
      throw new OnChainMismatchError(
        "RECOVERY_MODULE_MISMATCH", "ENS pq.recovery module address does not match on-chain recovery module",
      );
    }
  } else if (recoveryKind === "ccip_blob") {
    const commitment = own(parsedEns, "recoveryBlobSha256");
    if (pinnedBlobHash !== null && !constantTimeTextEqual(commitment, pinnedBlobHash)) {
      throw new OnChainMismatchError(
        "CCIP_BLOB_HASH_MISMATCH", "ENS ccip-blob digest does not match on-chain allowedCcipBlobHash",
      );
    }
    if (rawBlobHex === undefined || rawBlobHex === null || rawBlobHex === "") {
      throw new OnChainMismatchError(
        "MISSING_CCIP_BLOB", "pq.recovery references ccip-blob but no pq.ccip_blob payload was supplied",
      );
    }
    const blobHex = requireStr(rawBlobHex, "parsedEns.ccipBlobHex");
    const blobHash = sha256Hex(decodeBlobHex(blobHex, "parsedEns.ccipBlobHex"));
    if (!constantTimeTextEqual(commitment, blobHash)) {
      throw new OnChainMismatchError(
        "CCIP_BLOB_HASH_MISMATCH", "Recomputed sha256(ccipBlobHex) does not match parsedEns.recoveryBlobSha256",
      );
    }
    if (pinnedBlobHash !== null && !constantTimeTextEqual(blobHash, pinnedBlobHash)) {
      throw new OnChainMismatchError(
        "CCIP_BLOB_HASH_MISMATCH", "Recomputed sha256(ccipBlobHex) does not match on-chain allowedCcipBlobHash",
      );
    }
    const envelopeKey = own(options, "ccipEnvelopeKey") ?? null;
    if (envelopeKey === null) {
      throw new OnChainMismatchError(
        "MISSING_CCIP_KEY", "ccipEnvelopeKey is required to authenticate pq.ccip_blob fail-closed",
      );
    }
    const { recoveryHint } = verifyCcipReadResponse(
      { blobCount: 1, blobHex, gatewayUrl: own(options, "ccipGatewayUrl") ?? null }, envelopeKey,
      {
        expectedChainId: chainId, expectedAccount: account, expectedPqRoot: pqRoot, expectedEnsNode: ensNode,
        expectedScheme: scheme, now,
      },
    );
    const hintChainId = own(recoveryHint, "recoveryChainId") ?? chainId;
    if (hintChainId !== recoveryChainId) {
      throw new OnChainMismatchError(
        "RECOVERY_CHAIN_MISMATCH",
        `CCIP single-blob recoveryChainId ${String(hintChainId)} != on-chain ${recoveryChainId}`,
      );
    }
    const hintModule = own(recoveryHint, "recoveryModule") ?? null;
    if (recoveryModule === null && hintModule !== null) {
      throw new OnChainMismatchError(
        "RECOVERY_UNEXPECTED", "CCIP single-blob specifies recoveryModule but on-chain account has none",
      );
    }
    if (recoveryModule !== null && !constantTimeTextEqual(hintModule, recoveryModule)) {
      throw new OnChainMismatchError(
        "RECOVERY_MODULE_MISMATCH", "CCIP single-blob recoveryModule does not match on-chain recovery module",
      );
    }
  } else if (recoveryModule !== null) {
    throw new OnChainMismatchError(
      "RECOVERY_MISSING_IN_ENS", "On-chain account has a recovery module but ENS omitted pq.recovery",
    );
  }

  return {
    verified: true, authoritativeSource: "onchain_state", ensDiscoveryTrusted: false,
    chainId, account, ensNode, scheme, pqRoot, verifier,
    recoveryMode: recoveryKind, recoveryModule, ccipVerified: recoveryKind === "ccip_blob",
  };
}

/** Deterministic vectors shared with the `--vectors` output of `scripts/tools/ensip_pq_discovery.py`. */
export interface ParityVectors {
  readonly aadSlhHex: Hex;
  readonly aadLeanHex: Hex;
  readonly genericEnvelopeHex: Hex;
  readonly ccipBlobHex: Hex;
  readonly ccipBlobSha256: Hex32;
  readonly verifiedSlh: OnchainVerification;
  readonly verifiedCcip: OnchainVerification;
  readonly verifiedLean: OnchainVerification;
  readonly negativeCodes: Readonly<Record<string, DiscoveryErrorCode>>;
}

function captureCode(run: () => unknown): DiscoveryErrorCode {
  try {
    run();
  } catch (error) {
    if (error instanceof DiscoveryError) {
      return error.code;
    }
    throw error;
  }
  throw new Error("expected a DiscoveryError");
}

/** Build the parity vectors from fixed public test inputs, with keys in the order Python prints them. */
export function generateParityVectors(): ParityVectors {
  const envelopeKey = hexToBytes(`0x${"0123456789abcdef".repeat(4)}`);
  const nonce = hexToBytes("0xa0a1a2a3a4a5a6a7b0b1b2b3b4b5b6b7");
  const chainId = 11155111;
  const account = `0x${"11".repeat(20)}`;
  const recoveryModule = `0x${"33".repeat(20)}`;
  const ensNode = `0x${"55".repeat(32)}`;
  const slhRoot = `0x${"aa".repeat(32)}`;
  const quorumRoot = `0x${"bb".repeat(32)}`;
  const leanRoot = `0x${"cc".repeat(40)}`;
  const owner = `0x${"44".repeat(20)}`;
  const slhState: OnChainAccountState = {
    chainId, accountAddress: account, ensNode, ensOwner: owner, pqRoot: slhRoot, pqScheme: "slh-dsa-sha2-128s:v1",
    verifierAddress: `0x${"22".repeat(20)}`, recoveryModule,
  };
  const slhRecords = { "pq.scheme": "slh-dsa-sha2-128s:v1", "pq.root": slhRoot };

  const aadSlh = buildAad(chainId, account, slhRoot, ensNode);
  const genericEnvelope = sealEnvelope(envelopeKey, utf8ToBytes('{"hint":"opaque-v1"}'), aadSlh, { nonce });
  const ccipBlob = sealCcipSingleBlob(envelopeKey, {
    chainId, accountAddress: account, pqRoot: quorumRoot, ensNode, scheme: "erc8569-quorum:0xcf61b5e4",
    recoveryHint: { recoveryModule, sealedBundleDigest: `0x${"77".repeat(32)}` },
    nonce, issuedAt: 1798000000, expiresAt: 1800000000,
  });
  const ccipBlobHex = bytesToHex(ccipBlob);
  const ccipBlobSha256 = sha256Hex(ccipBlob);

  const parsedSlh = parseEnsip5Records({ ...slhRecords, "pq.recovery": `eip155:${chainId}:${recoveryModule}` });
  const parsedCcip = parseEnsip5Records({
    "pq.scheme": "erc8569-quorum:0xcf61b5e4", "pq.root": quorumRoot,
    "pq.recovery": `ccip-blob:v1:sha256=${ccipBlobSha256}`, "pq.ccip_blob": ccipBlobHex,
  });
  const parsedLean = parseEnsip5Records({ "pq.scheme": "leansphincs-160:v1", "pq.root": leanRoot });
  const ccipState: OnChainAccountState = {
    ...slhState, pqRoot: quorumRoot, pqScheme: "erc8569-quorum:0xcf61b5e4", allowedCcipBlobHash: ccipBlobSha256,
  };

  const vectors: ParityVectors = {
    aadSlhHex: bytesToHex(aadSlh),
    aadLeanHex: bytesToHex(buildAad(chainId, account, leanRoot, ensNode)),
    genericEnvelopeHex: bytesToHex(genericEnvelope),
    ccipBlobHex,
    ccipBlobSha256,
    verifiedSlh: verifyAgainstOnchainState(parsedSlh, { ...slhState, ensExpectedOwner: owner }),
    verifiedCcip: verifyAgainstOnchainState(parsedCcip, { ...ccipState, ensExpectedOwner: owner }, {
      ccipEnvelopeKey: envelopeKey, ccipGatewayUrl: "https://ccip.example.invalid/v1/blob", now: 1799000000,
    }),
    verifiedLean: verifyAgainstOnchainState(parsedLean, {
      ...slhState, pqRoot: leanRoot, pqScheme: "leansphincs-160:v1", recoveryModule: null,
    }),
    negativeCodes: {
      schemeDowngrade: captureCode(() => parseEnsip5Records({ ...slhRecords, "pq.scheme": "ecdsa" })),
      guardianLeakList: captureCode(() => parseEnsip5Records({
        ...slhRecords, "pq.recovery": `${account},${recoveryModule}`,
      })),
      spoofedRoot: captureCode(() => verifyAgainstOnchainState(parsedSlh, {
        ...slhState, pqRoot: `0x${"99".repeat(32)}`,
      })),
      wrongChainAad: captureCode(() => openEnvelope(
        envelopeKey, genericEnvelope, buildAad(1, account, slhRoot, ensNode), { expectedFlags: FLAG_GENERIC },
      )),
      ccipBlobDowngradeStripped: captureCode(() => verifyAgainstOnchainState(parsedSlh, {
        ...slhState, allowedCcipBlobHash: ccipBlobSha256,
      })),
      percentEncodedGatewayLeak: captureCode(() => validateCcipGatewayUrl(
        "https://ccip.example.invalid/v1/%67uardian/0",
      )),
      missingTimestampExpiringBlob: captureCode(() => verifyAgainstOnchainState(
        parsedCcip, ccipState, { ccipEnvelopeKey: envelopeKey },
      )),
      unsafeChainIdOverflow: captureCode(() => parseEnsip5Records({
        ...slhRecords, "pq.recovery": `eip155:${1n << 53n}:${recoveryModule}`,
      })),
    },
  };
  return JSON.parse(canonicalJson(vectors)) as ParityVectors;
}
