// SPDX-License-Identifier: MIT

/** WebAuthn credential wire codecs for RFC 9964 AKP and classical ES256. */

import { sha256 } from "@noble/hashes/sha2";
import { bytesEqual, bytesToHex, bytesToUint, concatBytes, hexToBytes, uintToBytes, utf8ToBytes } from "./bytes.js";
import { P256_HALF_N, P256_N, P256_P, p256PublicKeyFromPrivate } from "./signers/p256Raw.js";

export { P256_HALF_N, P256_N, P256_P };

export const COSE_KTY_EC2 = 2;
export const COSE_KTY_AKP = 7;

export const COSE_ALG_ES256 = -7;
export const COSE_ALG_ML_DSA_44 = -48;
export const COSE_ALG_ML_DSA_65 = -49;
export const COSE_ALG_ML_DSA_87 = -50;

export const COSE_CRV_P256 = 1;

export const COSE_LABEL_KTY = 1;
export const COSE_LABEL_ALG = 3;
export const COSE_LABEL_CRV_OR_PUB = -1;
export const COSE_LABEL_X_OR_PRIV = -2;
export const COSE_LABEL_Y = -3;

export const FLAG_UP = 0x01;
export const FLAG_UV = 0x04;
export const FLAG_BE = 0x08;
export const FLAG_BS = 0x10;
export const FLAG_AT = 0x40;
export const FLAG_ED = 0x80;

export type MlDsaAlgorithm =
  | typeof COSE_ALG_ML_DSA_44
  | typeof COSE_ALG_ML_DSA_65
  | typeof COSE_ALG_ML_DSA_87;

export interface MlDsaSpec {
  readonly name: "ML-DSA-44" | "ML-DSA-65" | "ML-DSA-87";
  readonly pubLen: number;
  readonly sigLen: number;
  readonly spkiPrefix: Uint8Array;
}

const mlDsaSpecs = new Map<MlDsaAlgorithm, MlDsaSpec>([
  [COSE_ALG_ML_DSA_44, {
    name: "ML-DSA-44",
    pubLen: 1312,
    sigLen: 2420,
    spkiPrefix: hexToBytes("0x30820532300b06096086480165030403110382052100"),
  }],
  [COSE_ALG_ML_DSA_65, {
    name: "ML-DSA-65",
    pubLen: 1952,
    sigLen: 3309,
    spkiPrefix: hexToBytes("0x308207b2300b0609608648016503040312038207a100"),
  }],
  [COSE_ALG_ML_DSA_87, {
    name: "ML-DSA-87",
    pubLen: 2592,
    sigLen: 4627,
    spkiPrefix: hexToBytes("0x30820a32300b060960864801650304031303820a2100"),
  }],
]);

/** Snapshot of the ML-DSA wire parameters. Codecs keep a private copy for validation. */
export const ML_DSA_SPECS: ReadonlyMap<number, MlDsaSpec> = new Map(
  [...mlDsaSpecs].map(([alg, spec]) => [alg, { ...spec, spkiPrefix: spec.spkiPrefix.slice() }]),
);

export const P256_A = P256_P - 3n;
export const P256_B = 0x5ac635d8aa3a93e7b3ebbd55769886bc651d06b0cc53b0f63bce3c3e27d2604bn;
export const P256_GX = 0x6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296n;
export const P256_GY = 0x4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5n;

export const EIP7951_PRECOMPILE = "0x0000000000000000000000000000000000000100";
export const EIP7951_GAS = 6900;
export const MAX_CBOR_DEPTH = 32;
export const MAX_CREDENTIAL_ID_LEN = 1023;
const MAX_UINT64 = (1n << 64n) - 1n;

export class CborError extends Error {
  constructor(message: string, options?: ErrorOptions) {
    super(message, options);
    this.name = "CborError";
  }
}

export class WebAuthnError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "WebAuthnError";
  }
}

export type CborMapKey = number | bigint | string | Uint8Array;
export type CborMap = Map<CborMapKey, CborValue>;
export type CborValue = CborMapKey | boolean | null | CborValue[] | CborMap;

function toHex(bytes: Uint8Array): string {
  return bytesToHex(bytes).slice(2);
}

function joinCbor(parts: readonly Uint8Array[]): Uint8Array {
  // CBOR arrays and maps may contain more entries than a function can take as arguments.
  const out = new Uint8Array(parts.reduce((length, part) => length + part.length, 0));
  let offset = 0;
  for (const part of parts) {
    out.set(part, offset);
    offset += part.length;
  }
  return out;
}

function encodeCborHead(major: number, value: bigint): Uint8Array {
  if (value < 0n || value > MAX_UINT64) {
    throw new CborError(`CBOR unsigned argument out of uint64 range: ${value}`);
  }
  const prefix = major << 5;
  if (value < 24n) return Uint8Array.of(prefix | Number(value));
  if (value <= 0xffn) return Uint8Array.of(prefix | 24, Number(value));
  if (value <= 0xffffn) return concatBytes(Uint8Array.of(prefix | 25), uintToBytes(value, 2));
  if (value <= 0xffffffffn) return concatBytes(Uint8Array.of(prefix | 26), uintToBytes(value, 4));
  return concatBytes(Uint8Array.of(prefix | 27), uintToBytes(value, 8));
}

function isCborInteger(value: unknown): value is number | bigint {
  return typeof value === "bigint" || (typeof value === "number" && Number.isSafeInteger(value));
}

function isSupportedMapKey(key: unknown): key is CborMapKey {
  return typeof key === "string" || isCborInteger(key) || key instanceof Uint8Array;
}

function isPlainObject(value: unknown): value is Record<string, unknown> {
  if (typeof value !== "object" || value === null || Array.isArray(value)) return false;
  const proto = Object.getPrototypeOf(value);
  return proto === Object.prototype || proto === null;
}

function compareBytes(left: Uint8Array, right: Uint8Array): number {
  const length = Math.min(left.length, right.length);
  for (let i = 0; i < length; i++) {
    const difference = left[i]! - right[i]!;
    if (difference !== 0) return difference;
  }
  return left.length - right.length;
}

/** Encode the supported CBOR types in RFC 8949 core deterministic order. */
export function encodeCbor(value: unknown, depth = 0): Uint8Array {
  if (!Number.isInteger(depth) || depth < 0 || depth > MAX_CBOR_DEPTH) {
    throw new CborError("CBOR encoding depth exceeded");
  }
  return encodeCborItem(value, depth);
}

function encodeCborItem(value: unknown, depth: number): Uint8Array {
  if (depth > MAX_CBOR_DEPTH) throw new CborError("CBOR encoding depth exceeded");
  if (value === null) return Uint8Array.of(0xf6);
  if (typeof value === "boolean") return Uint8Array.of(value ? 0xf5 : 0xf4);
  if (isCborInteger(value)) {
    const integer = BigInt(value);
    return integer >= 0n ? encodeCborHead(0, integer) : encodeCborHead(1, -1n - integer);
  }
  if (value instanceof Uint8Array) {
    return concatBytes(encodeCborHead(2, BigInt(value.length)), value);
  }
  if (typeof value === "string") {
    let utf8: Uint8Array;
    try {
      utf8 = utf8ToBytes(value);
    } catch (cause) {
      throw new CborError("invalid unpaired surrogate in CBOR text string", { cause });
    }
    return concatBytes(encodeCborHead(3, BigInt(utf8.length)), utf8);
  }
  if (Array.isArray(value)) {
    const parts = [encodeCborHead(4, BigInt(value.length))];
    for (const item of value) parts.push(encodeCborItem(item, depth + 1));
    return joinCbor(parts);
  }
  if (value instanceof Map || isPlainObject(value)) {
    const entries: Iterable<[unknown, unknown]> = value instanceof Map ? value : Object.entries(value);
    const encoded: [Uint8Array, Uint8Array][] = [];
    const seenKeys = new Set<string>();
    for (const [key, item] of entries) {
      if (!isSupportedMapKey(key)) throw new CborError(`unsupported CBOR map key type: ${typeof key}`);
      const keyBytes = encodeCborItem(key, depth + 1);
      const keyHex = toHex(keyBytes);
      if (seenKeys.has(keyHex)) throw new CborError("duplicate encoded CBOR map key");
      seenKeys.add(keyHex);
      encoded.push([keyBytes, encodeCborItem(item, depth + 1)]);
    }
    encoded.sort(([left], [right]) => compareBytes(left, right));
    return joinCbor([encodeCborHead(5, BigInt(encoded.length)), ...encoded.flat()]);
  }
  throw new CborError(`unsupported CBOR value type: ${typeof value}`);
}

function readCborArg(data: Uint8Array, offset: number, ai: number): [bigint, number] {
  if (ai < 24) return [BigInt(ai), offset];
  if (ai === 31) throw new CborError("indefinite-length CBOR items are rejected in strict mode");
  if (ai > 27) throw new CborError(`reserved CBOR additional info: ${ai}`);
  const size = 1 << (ai - 24);
  const end = offset + size;
  if (end > data.length) throw new CborError(`truncated ${size}-byte CBOR argument`);
  const value = bytesToUint(data.subarray(offset, end));
  const minimum = size === 1 ? 24n : 1n << BigInt(4 * size);
  if (value < minimum) throw new CborError(`non-minimal CBOR integer encoding (ai=${ai}, val=${value})`);
  return [value, end];
}

function safeNumberOrBigInt(value: bigint): number | bigint {
  const number = Number(value);
  return Number.isSafeInteger(number) ? number : value;
}

const utf8StrictDecoder = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true });

/** Decode a single strict CBOR item from a byte offset and return the next offset. */
export function decodeCborPrefix(input: Uint8Array, offset = 0, depth = 0): [CborValue, number] {
  if (!(input instanceof Uint8Array)) throw new CborError("CBOR input must be Uint8Array");
  if (!Number.isInteger(offset) || offset < 0 || offset >= input.length) {
    throw new CborError("unexpected end of CBOR input");
  }
  if (!Number.isInteger(depth) || depth < 0) throw new CborError("invalid CBOR nesting depth");
  return decodeCborItem(input, offset, depth);
}

function decodeCborItem(data: Uint8Array, offset: number, depth: number): [CborValue, number] {
  if (depth > MAX_CBOR_DEPTH) throw new CborError("CBOR nesting depth exceeded");
  if (offset >= data.length) throw new CborError("unexpected end of CBOR input");
  const head = data[offset]!;
  const major = head >> 5;
  const ai = head & 0x1f;

  if (major === 6) throw new CborError("CBOR tags are unsupported in strict WebAuthn/COSE mode");
  if (major === 7) {
    if (ai === 20) return [false, offset + 1];
    if (ai === 21) return [true, offset + 1];
    if (ai === 22) return [null, offset + 1];
    if (ai === 31) throw new CborError("unexpected CBOR break stop code");
    throw new CborError(`unsupported CBOR simple/float value (ai=${ai})`);
  }

  const [arg, next] = readCborArg(data, offset + 1, ai);
  if (major === 0) return [safeNumberOrBigInt(arg), next];
  if (major === 1) return [safeNumberOrBigInt(-1n - arg), next];

  const limit = major === 5 ? Math.floor((data.length - next) / 2) : data.length - next;
  if (arg > BigInt(limit)) {
    const kind = ["byte string", "text string", "array", "map"][major - 2];
    throw new CborError(`truncated CBOR ${kind}`);
  }
  const length = Number(arg);
  if (major === 2) return [new Uint8Array(data.subarray(next, next + length)), next + length];
  if (major === 3) {
    try {
      return [utf8StrictDecoder.decode(data.subarray(next, next + length)), next + length];
    } catch (cause) {
      throw new CborError("invalid UTF-8 in CBOR text string", { cause });
    }
  }

  let pos = next;
  if (major === 4) {
    const items: CborValue[] = [];
    for (let i = 0; i < length; i++) {
      const [item, after] = decodeCborItem(data, pos, depth + 1);
      items.push(item);
      pos = after;
    }
    return [items, pos];
  }
  const result: CborMap = new Map();
  const seenRawKeys = new Set<string>();
  for (let i = 0; i < length; i++) {
    const [key, afterKey] = decodeCborItem(data, pos, depth + 1);
    if (!isSupportedMapKey(key)) throw new CborError(`unsupported CBOR map key type: ${typeof key}`);
    const rawKey = toHex(data.subarray(pos, afterKey));
    if (seenRawKeys.has(rawKey) || result.has(key)) {
      throw new CborError(`duplicate CBOR map key: ${String(key)}`);
    }
    seenRawKeys.add(rawKey);
    const [item, afterItem] = decodeCborItem(data, afterKey, depth + 1);
    result.set(key, item);
    pos = afterItem;
  }
  return [result, pos];
}

/** Decode one strict CBOR item and reject trailing bytes. */
export function decodeCbor(input: Uint8Array): CborValue {
  const [value, next] = decodeCborPrefix(input);
  if (next !== input.length) {
    throw new CborError(`trailing bytes after CBOR item (${input.length - next} unexpected byte(s))`);
  }
  return value;
}

/** Check the affine P-256 curve equation and the canonical field bounds. */
export function p256IsOnCurve(x: bigint, y: bigint): boolean {
  if (typeof x !== "bigint" || typeof y !== "bigint") return false;
  if (x < 0n || x >= P256_P || y < 0n || y >= P256_P) return false;
  return (y * y) % P256_P === (x * x * x + P256_A * x + P256_B) % P256_P;
}

/** Derive scalar * G for deterministic test vectors. */
export function p256ScalarMultG(scalar: bigint): [bigint, bigint] {
  if (typeof scalar !== "bigint" || scalar < 1n || scalar >= P256_N) {
    throw new WebAuthnError("P-256 scalar out of range [1, N-1]");
  }
  const point = hexToBytes(p256PublicKeyFromPrivate(uintToBytes(scalar, 32)));
  return [bytesToUint(point.subarray(0, 32)), bytesToUint(point.subarray(32))];
}

function parseDerUint(data: Uint8Array, offset: number): [bigint, number] {
  if (offset + 2 > data.length) throw new WebAuthnError("truncated ASN.1 DER INTEGER");
  if (data[offset] !== 0x02) throw new WebAuthnError("expected ASN.1 INTEGER tag 0x02");
  const length = data[offset + 1]!;
  if (length === 0 || (length & 0x80) !== 0) throw new WebAuthnError("invalid ASN.1 DER INTEGER length");
  const start = offset + 2;
  const end = start + length;
  if (end > data.length) throw new WebAuthnError("truncated ASN.1 DER INTEGER body");
  if (data[start]! & 0x80) throw new WebAuthnError("negative ASN.1 DER INTEGER in ECDSA signature");
  if (length > 1 && data[start] === 0 && (data[start + 1]! & 0x80) === 0) {
    throw new WebAuthnError("non-minimal leading zero in ASN.1 DER INTEGER");
  }
  return [bytesToUint(data.subarray(start, end)), end];
}

function encodeDerUint(bytes: Uint8Array): Uint8Array {
  const start = bytes.findIndex((byte) => byte !== 0);
  const body = bytes.subarray(start);
  return body[0]! & 0x80
    ? concatBytes(Uint8Array.of(0x02, body.length + 1, 0), body)
    : concatBytes(Uint8Array.of(0x02, body.length), body);
}

export function es256RawToDer(rawSig: Uint8Array): Uint8Array {
  if (!(rawSig instanceof Uint8Array) || rawSig.length !== 64) {
    throw new WebAuthnError("ES256 raw signature must be exactly 64 bytes");
  }
  const rBytes = rawSig.subarray(0, 32);
  const sBytes = rawSig.subarray(32);
  const r = bytesToUint(rBytes);
  const s = bytesToUint(sBytes);
  if (r < 1n || r >= P256_N || s < 1n || s >= P256_N) {
    throw new WebAuthnError("ES256 r or s out of range [1, N-1]");
  }
  const rDer = encodeDerUint(rBytes);
  const sDer = encodeDerUint(sBytes);
  return concatBytes(Uint8Array.of(0x30, rDer.length + sDer.length), rDer, sDer);
}

export interface Es256DerOptions {
  readonly rejectHighS?: boolean;
}

/** Convert strict ES256 DER to 64-byte r || s, normalizing high s by default. */
export function es256DerToRaw(derSig: Uint8Array, options: Es256DerOptions = {}): Uint8Array {
  if (!(derSig instanceof Uint8Array)) throw new WebAuthnError("DER signature must be Uint8Array");
  if (derSig.length < 8) throw new WebAuthnError("ASN.1 DER signature too short");
  if (derSig[0] !== 0x30) throw new WebAuthnError("expected ASN.1 SEQUENCE tag 0x30");
  const seqLen = derSig[1]!;
  if ((seqLen & 0x80) !== 0 || 2 + seqLen !== derSig.length) {
    throw new WebAuthnError("ASN.1 DER SEQUENCE length mismatch or trailing bytes");
  }
  const [r, afterR] = parseDerUint(derSig, 2);
  const [s, afterS] = parseDerUint(derSig, afterR);
  if (afterS !== derSig.length) throw new WebAuthnError("trailing bytes inside ASN.1 DER SEQUENCE");
  if (r < 1n || r >= P256_N) throw new WebAuthnError("ES256 r out of range [1, N-1]");
  if (s < 1n || s >= P256_N) throw new WebAuthnError("ES256 s out of range [1, N-1]");
  if (s > P256_HALF_N && options && typeof options === "object"
      && Object.hasOwn(options, "rejectHighS") && options.rejectHighS) {
    throw new WebAuthnError("high-s ES256 signature rejected (strict low-s consumer policy)");
  }
  return concatBytes(uintToBytes(r, 32), uintToBytes(s > P256_HALF_N ? P256_N - s : s, 32));
}

export interface ParsedAkpPublicKey {
  readonly kty: typeof COSE_KTY_AKP;
  readonly alg: MlDsaAlgorithm;
  readonly algorithm: MlDsaSpec["name"];
  readonly pubBytes: Uint8Array;
  readonly crv: null;
  readonly x: null;
  readonly y: null;
}

export interface ParsedEs256PublicKey {
  readonly kty: typeof COSE_KTY_EC2;
  readonly alg: typeof COSE_ALG_ES256;
  readonly algorithm: "ES256";
  readonly pubBytes: Uint8Array;
  readonly crv: typeof COSE_CRV_P256;
  readonly x: Uint8Array;
  readonly y: Uint8Array;
}

export type ParsedCosePublicKey = ParsedAkpPublicKey | ParsedEs256PublicKey;

function isMlDsaAlgorithm(alg: unknown): alg is MlDsaAlgorithm {
  return alg === COSE_ALG_ML_DSA_44 || alg === COSE_ALG_ML_DSA_65 || alg === COSE_ALG_ML_DSA_87;
}

function mlDsaSpec(alg: number): MlDsaSpec {
  if (!isMlDsaAlgorithm(alg)) throw new WebAuthnError(`unsupported ML-DSA COSE alg: ${alg}`);
  return mlDsaSpecs.get(alg)!;
}

/** Wrap a raw ML-DSA public key in RFC 9881 SubjectPublicKeyInfo DER. */
export function encodeSpkiDerMlDsa(alg: number, pubBytes: Uint8Array): Uint8Array {
  const spec = mlDsaSpec(alg);
  if (!(pubBytes instanceof Uint8Array) || pubBytes.length !== spec.pubLen) {
    throw new WebAuthnError(`${spec.name} public key must be exactly ${spec.pubLen} bytes`);
  }
  return concatBytes(spec.spkiPrefix, pubBytes);
}

/** Extract a raw ML-DSA public key from exact RFC 9881 SubjectPublicKeyInfo DER. */
export function decodeSpkiDerMlDsa(alg: number, derBytes: Uint8Array): Uint8Array {
  const spec = mlDsaSpec(alg);
  if (!(derBytes instanceof Uint8Array)) throw new WebAuthnError("SPKI DER input must be Uint8Array");
  const prefixLen = spec.spkiPrefix.length;
  if (derBytes.length !== prefixLen + spec.pubLen || !bytesEqual(derBytes.subarray(0, prefixLen), spec.spkiPrefix)) {
    throw new WebAuthnError(`invalid ${spec.name} SPKI DER encoding`);
  }
  return new Uint8Array(derBytes.subarray(prefixLen));
}

export function encodeCoseAkpPublicKey(alg: number, pubBytes: Uint8Array): Uint8Array {
  const spec = mlDsaSpec(alg);
  if (!(pubBytes instanceof Uint8Array) || pubBytes.length !== spec.pubLen) {
    throw new WebAuthnError(`${spec.name} public key must be exactly ${spec.pubLen} bytes`);
  }
  return encodeCbor(new Map<number, CborValue>([
    [COSE_LABEL_KTY, COSE_KTY_AKP],
    [COSE_LABEL_ALG, alg],
    [COSE_LABEL_CRV_OR_PUB, pubBytes],
  ]));
}

export function encodeCoseEs256PublicKey(x: Uint8Array, y: Uint8Array): Uint8Array {
  if (!(x instanceof Uint8Array) || x.length !== 32) throw new WebAuthnError("ES256 x must be exactly 32 bytes");
  if (!(y instanceof Uint8Array) || y.length !== 32) throw new WebAuthnError("ES256 y must be exactly 32 bytes");
  if (!p256IsOnCurve(bytesToUint(x), bytesToUint(y))) {
    throw new WebAuthnError("ES256 (x, y) point is not on NIST P-256");
  }
  return encodeCbor(new Map<number, CborValue>([
    [COSE_LABEL_KTY, COSE_KTY_EC2],
    [COSE_LABEL_ALG, COSE_ALG_ES256],
    [COSE_LABEL_CRV_OR_PUB, COSE_CRV_P256],
    [COSE_LABEL_X_OR_PRIV, x],
    [COSE_LABEL_Y, y],
  ]));
}

const akpLabels = new Set<unknown>([COSE_LABEL_KTY, COSE_LABEL_ALG, COSE_LABEL_CRV_OR_PUB]);
const ec2Labels = new Set<unknown>([...akpLabels, COSE_LABEL_X_OR_PRIV, COSE_LABEL_Y]);

export function parseCosePublicKeyMap(coseMap: unknown): ParsedCosePublicKey {
  if (!(coseMap instanceof Map)) throw new WebAuthnError("COSE_Key must be a CBOR map");
  const kty: unknown = coseMap.get(COSE_LABEL_KTY);
  const alg: unknown = coseMap.get(COSE_LABEL_ALG);
  if (kty === COSE_KTY_AKP) {
    if (!isMlDsaAlgorithm(alg)) throw new WebAuthnError(`unsupported AKP COSE alg: ${String(alg)}`);
    if (coseMap.has(COSE_LABEL_X_OR_PRIV)) {
      throw new WebAuthnError("private seed parameter (-2) must not appear in public AKP COSE_Key");
    }
    for (const key of coseMap.keys()) {
      if (!akpLabels.has(key)) throw new WebAuthnError(`unexpected AKP COSE_Key label: ${String(key)}`);
    }
    const pub: unknown = coseMap.get(COSE_LABEL_CRV_OR_PUB);
    if (!(pub instanceof Uint8Array)) throw new WebAuthnError("AKP public key (-1) must be a CBOR byte string");
    const spec = mlDsaSpec(alg);
    if (pub.length !== spec.pubLen) {
      throw new WebAuthnError(`${spec.name} public key length mismatch: got ${pub.length}, expected ${spec.pubLen}`);
    }
    return { kty, alg, algorithm: spec.name, pubBytes: new Uint8Array(pub), crv: null, x: null, y: null };
  }
  if (kty === COSE_KTY_EC2) {
    if (alg !== COSE_ALG_ES256) throw new WebAuthnError(`unsupported EC2 COSE alg: ${String(alg)} (expected -7)`);
    for (const key of coseMap.keys()) {
      if (!ec2Labels.has(key)) throw new WebAuthnError(`unexpected EC2 COSE_Key label: ${String(key)}`);
    }
    const crv: unknown = coseMap.get(COSE_LABEL_CRV_OR_PUB);
    const x: unknown = coseMap.get(COSE_LABEL_X_OR_PRIV);
    const y: unknown = coseMap.get(COSE_LABEL_Y);
    if (crv !== COSE_CRV_P256) throw new WebAuthnError(`unsupported EC2 curve: ${String(crv)} (expected 1 / P-256)`);
    if (!(x instanceof Uint8Array) || x.length !== 32) throw new WebAuthnError("ES256 x (-2) must be a 32-byte string");
    if (!(y instanceof Uint8Array) || y.length !== 32) throw new WebAuthnError("ES256 y (-3) must be a 32-byte string");
    if (!p256IsOnCurve(bytesToUint(x), bytesToUint(y))) {
      throw new WebAuthnError("ES256 public key point is not on NIST P-256");
    }
    return { kty, alg, algorithm: "ES256", pubBytes: concatBytes(x, y), crv, x: new Uint8Array(x), y: new Uint8Array(y) };
  }
  throw new WebAuthnError(`unsupported COSE key type (kty): ${String(kty)}`);
}

export function parseCosePublicKey(coseBytes: Uint8Array): ParsedCosePublicKey {
  return parseCosePublicKeyMap(decodeCbor(coseBytes));
}

export interface EncodeAuthenticatorDataOptions {
  readonly aaguid?: Uint8Array | null;
  readonly credentialId?: Uint8Array | null;
  readonly coseKeyBytes?: Uint8Array | null;
  readonly extensions?: ReadonlyMap<CborMapKey, unknown> | Readonly<Record<string, unknown>> | null;
}

export interface EncodeAttestationObjectOptions {
  readonly fmt?: string;
  readonly attStmt?: ReadonlyMap<CborMapKey, unknown> | Readonly<Record<string, unknown>> | null;
}

export interface ParseAuthenticatorDataOptions {
  /** Require attested credential data. Defaults to true. */
  readonly requireAttestedCredential?: boolean;
}

export interface ParsedAuthenticatorData {
  readonly rpIdHash: Uint8Array;
  readonly flags: number;
  readonly signCount: number;
  readonly aaguid: Uint8Array | null;
  readonly credentialId: Uint8Array | null;
  readonly coseKeyBytes: Uint8Array | null;
  readonly publicKey: ParsedCosePublicKey | null;
  readonly extensions: CborMap | null;
}

export interface ParsedAttestationObject {
  readonly fmt: string;
  readonly attStmt: CborMap;
  readonly authDataBytes: Uint8Array;
  readonly authData: ParsedAuthenticatorData;
}

function checkBackupFlags(flags: number): void {
  if ((flags & FLAG_BS) && !(flags & FLAG_BE)) {
    throw new WebAuthnError("invalid authenticatorData flags: BS (0x10) cannot be set without BE (0x08)");
  }
}

export function encodeAuthenticatorData(
  rpIdHash: Uint8Array,
  flags: number,
  signCount: number,
  { aaguid = null, credentialId = null, coseKeyBytes = null, extensions = null }: EncodeAuthenticatorDataOptions = {},
): Uint8Array {
  if (!(rpIdHash instanceof Uint8Array) || rpIdHash.length !== 32) {
    throw new WebAuthnError("rpIdHash must be exactly 32 bytes");
  }
  if (!Number.isInteger(flags) || flags < 0 || flags > 0xff) throw new WebAuthnError("flags must fit in uint8");
  checkBackupFlags(flags);
  if (!Number.isInteger(signCount) || signCount < 0 || signCount > 0xffffffff) {
    throw new WebAuthnError("signCount must fit in uint32");
  }

  const parts = [rpIdHash, Uint8Array.of(flags), uintToBytes(signCount, 4)];
  if (flags & FLAG_AT) {
    if (!(aaguid instanceof Uint8Array) || aaguid.length !== 16) {
      throw new WebAuthnError("aaguid must be exactly 16 bytes when AT flag is set");
    }
    if (!(credentialId instanceof Uint8Array) || credentialId.length < 1 || credentialId.length > MAX_CREDENTIAL_ID_LEN) {
      throw new WebAuthnError(`credentialId length must be in [1, ${MAX_CREDENTIAL_ID_LEN}]`);
    }
    if (!(coseKeyBytes instanceof Uint8Array) || coseKeyBytes.length === 0) {
      throw new WebAuthnError("coseKeyBytes is required when AT flag is set");
    }
    parseCosePublicKey(coseKeyBytes);
    parts.push(aaguid, uintToBytes(credentialId.length, 2), credentialId, coseKeyBytes);
  } else if (aaguid !== null || credentialId !== null || coseKeyBytes !== null) {
    throw new WebAuthnError("attestedCredentialData fields supplied without AT flag (0x40)");
  }

  if (flags & FLAG_ED) {
    if (!(extensions instanceof Map) && !isPlainObject(extensions)) {
      throw new WebAuthnError("extensions map required when ED flag (0x80) is set");
    }
    parts.push(encodeCbor(extensions));
  } else if (extensions !== null) {
    throw new WebAuthnError("extensions supplied without ED flag (0x80)");
  }
  return concatBytes(...parts);
}

export function parseAuthenticatorData(
  authData: Uint8Array,
  options: ParseAuthenticatorDataOptions = {},
): ParsedAuthenticatorData {
  // Only an explicit own boolean false disables the check; omitted, nullish, or falsy non-false values stay fail-closed.
  const requireAttestedCredential = !(options && typeof options === "object"
    && Object.hasOwn(options, "requireAttestedCredential") && options.requireAttestedCredential === false);
  if (!(authData instanceof Uint8Array)) throw new WebAuthnError("authData must be Uint8Array");
  if (authData.length < 37) {
    throw new WebAuthnError(`authenticatorData too short: ${authData.length} bytes (minimum 37)`);
  }
  const raw = new Uint8Array(authData);
  const rpIdHash = raw.slice(0, 32);
  const flags = raw[32]!;
  checkBackupFlags(flags);
  const view = new DataView(raw.buffer);
  const signCount = view.getUint32(33);
  let pos = 37;
  if (requireAttestedCredential && !(flags & FLAG_AT)) {
    throw new WebAuthnError("authenticatorData missing AT flag (0x40); no credentialPublicKey");
  }

  let aaguid = null;
  let credentialId = null;
  let coseKeyBytes = null;
  let publicKey = null;
  if (flags & FLAG_AT) {
    if (pos + 18 > raw.length) throw new WebAuthnError("truncated attestedCredentialData header");
    aaguid = raw.slice(pos, pos + 16);
    pos += 16;
    const credIdLen = view.getUint16(pos);
    pos += 2;
    if (credIdLen < 1 || credIdLen > MAX_CREDENTIAL_ID_LEN) {
      throw new WebAuthnError(`invalid credentialIdLength: ${credIdLen}`);
    }
    if (pos + credIdLen > raw.length) throw new WebAuthnError("truncated credentialId in attestedCredentialData");
    credentialId = raw.slice(pos, pos + credIdLen);
    pos += credIdLen;

    const [coseMap, afterCose] = decodeCborPrefix(raw, pos);
    coseKeyBytes = raw.slice(pos, afterCose);
    publicKey = parseCosePublicKeyMap(coseMap);
    pos = afterCose;
  }
  let extensions = null;
  if (flags & FLAG_ED) {
    const [extensionValue, afterExtension] = decodeCborPrefix(raw, pos);
    if (!(extensionValue instanceof Map)) throw new WebAuthnError("authenticatorData extensions must be a CBOR map");
    extensions = extensionValue;
    pos = afterExtension;
  }
  if (pos !== raw.length) {
    throw new WebAuthnError(`trailing bytes in authenticatorData (${raw.length - pos} unexpected byte(s))`);
  }
  return { rpIdHash, flags, signCount, aaguid, credentialId, coseKeyBytes, publicKey, extensions };
}

export function encodeAttestationObject(
  authData: Uint8Array,
  { fmt = "none", attStmt = null }: EncodeAttestationObjectOptions = {},
): Uint8Array {
  if (!(authData instanceof Uint8Array)) throw new WebAuthnError("attestationObject authData must be Uint8Array");
  if (typeof fmt !== "string" || fmt.length === 0) {
    throw new WebAuthnError("attestationObject fmt must be a non-empty string");
  }
  const stmt = attStmt ?? new Map();
  if (!(stmt instanceof Map) && !isPlainObject(stmt)) {
    throw new WebAuthnError("attestationObject attStmt must be a map");
  }
  const stmtSize = stmt instanceof Map ? stmt.size : Object.keys(stmt).length;
  if (fmt === "none" && stmtSize !== 0) throw new WebAuthnError("none attestation format requires empty attStmt");
  return encodeCbor({ fmt, attStmt: stmt, authData });
}

/** Extract the credential without interpreting or verifying the attestation statement. */
export function parseAttestationObject(
  attestationBytes: Uint8Array,
  options: ParseAuthenticatorDataOptions = {},
): ParsedAttestationObject {
  const obj = decodeCbor(attestationBytes);
  if (!(obj instanceof Map)) throw new WebAuthnError("attestationObject must be a CBOR map");
  const allowedKeys = new Set<CborMapKey>(["fmt", "attStmt", "authData"]);
  for (const key of obj.keys()) {
    if (!allowedKeys.has(key)) throw new WebAuthnError(`unexpected attestationObject key: ${String(key)}`);
  }
  const fmt = obj.get("fmt");
  const attStmt = obj.get("attStmt");
  const authDataBytes = obj.get("authData");
  if (typeof fmt !== "string" || fmt.length === 0) throw new WebAuthnError("attestationObject missing valid string 'fmt'");
  if (!(attStmt instanceof Map)) throw new WebAuthnError("attestationObject missing valid map 'attStmt'");
  if (fmt === "none" && attStmt.size !== 0) throw new WebAuthnError("none attestation format requires empty attStmt");
  if (!(authDataBytes instanceof Uint8Array)) throw new WebAuthnError("attestationObject missing valid bytes 'authData'");
  return { fmt, attStmt, authDataBytes, authData: parseAuthenticatorData(authDataBytes, options) };
}

function expandDeterministicBytes(label: string, length: number): Uint8Array {
  const out = new Uint8Array(length);
  for (let offset = 0, counter = 0; offset < length; counter++) {
    const chunk = sha256(utf8ToBytes(`${label}:${counter}`)).subarray(0, length - offset);
    out.set(chunk, offset);
    offset += chunk.length;
  }
  return out;
}

interface ProbeVectorBase {
  rp_id: string;
  rp_id_hash_hex: string;
  flags: number;
  sign_count: number;
  aaguid_hex: string;
  credential_id_hex: string;
  cose_key_len: number;
  auth_data_len: number;
  attestation_object_len: number;
  pubkey_len: number;
}

export interface MlDsaProbeVector extends ProbeVectorBase {
  name: MlDsaSpec["name"];
  cose_kty: typeof COSE_KTY_AKP;
  cose_alg: MlDsaAlgorithm;
  cose_key_sha256_hex: string;
  auth_data_sha256_hex: string;
  attestation_object_sha256_hex: string;
  pubkey_sha256_hex: string;
  sig_wire_len: number;
  spki_der_len: number;
  spki_der_sha256_hex: string;
}

export interface Es256ProbeVector extends ProbeVectorBase {
  name: "ES256";
  cose_kty: typeof COSE_KTY_EC2;
  cose_alg: typeof COSE_ALG_ES256;
  cose_crv: typeof COSE_CRV_P256;
  cose_key_hex: string;
  auth_data_hex: string;
  attestation_object_hex: string;
  x_hex: string;
  y_hex: string;
  sig_raw_len: number;
  sig_der_wire_range: [number, number];
  eip7951: {
    precompile: typeof EIP7951_PRECOMPILE;
    gas: typeof EIP7951_GAS;
    der_low_s_hex: string;
    der_low_s_len: number;
    der_high_s_hex: string;
    der_high_s_len: number;
    normalized_raw_64b_hex: string;
  };
}

export interface WebAuthnPqcVectors {
  schema: "webauthn-pqc-cose-vectors/v1";
  standards: { webauthn: string; cose_pqc: string; cbor: string; evm_p256: string };
  pubKeyCredParams_probe_order: (MlDsaAlgorithm | typeof COSE_ALG_ES256)[];
  vectors: (MlDsaProbeVector | Es256ProbeVector)[];
}

/** Generate the canonical deterministic WebAuthn PQC probe vectors. */
export function generateVectors(): WebAuthnPqcVectors {
  const rpId = "probe.glaux.example";
  const rpIdHash = sha256(utf8ToBytes(rpId));
  const flags = FLAG_UP | FLAG_UV | FLAG_AT;
  const aaguid = hexToBytes("0x00112233445566778899aabbccddeeff");
  const common = { rp_id: rpId, rp_id_hash_hex: toHex(rpIdHash), flags };
  const vectors: WebAuthnPqcVectors["vectors"] = [];

  let signCount = 0;
  for (const [alg, spec] of mlDsaSpecs) {
    signCount++;
    const pub = expandDeterministicBytes(`webauthn-pqc-probe:${spec.name}:pub`, spec.pubLen);
    const credentialId = expandDeterministicBytes(`webauthn-pqc-probe:${spec.name}:cred`, 32);
    const cose = encodeCoseAkpPublicKey(alg, pub);
    const authData = encodeAuthenticatorData(rpIdHash, flags, signCount, { aaguid, credentialId, coseKeyBytes: cose });
    const attestation = encodeAttestationObject(authData);
    const parsed = parseAttestationObject(attestation).authData.publicKey!;
    const spki = encodeSpkiDerMlDsa(alg, parsed.pubBytes);
    vectors.push({
      name: spec.name,
      cose_kty: COSE_KTY_AKP,
      cose_alg: alg,
      ...common,
      sign_count: signCount,
      aaguid_hex: toHex(aaguid),
      credential_id_hex: toHex(credentialId),
      cose_key_len: cose.length,
      cose_key_sha256_hex: toHex(sha256(cose)),
      auth_data_len: authData.length,
      auth_data_sha256_hex: toHex(sha256(authData)),
      attestation_object_len: attestation.length,
      attestation_object_sha256_hex: toHex(sha256(attestation)),
      pubkey_len: parsed.pubBytes.length,
      pubkey_sha256_hex: toHex(sha256(parsed.pubBytes)),
      sig_wire_len: spec.sigLen,
      spki_der_len: spki.length,
      spki_der_sha256_hex: toHex(sha256(spki)),
    });
  }

  const seed = bytesToUint(sha256(utf8ToBytes("webauthn-pqc-probe:ES256:scalar")));
  const [xInt, yInt] = p256ScalarMultG((seed % (P256_N - 1n)) + 1n);
  const x = uintToBytes(xInt, 32);
  const y = uintToBytes(yInt, 32);
  const credentialId = expandDeterministicBytes("webauthn-pqc-probe:ES256:cred", 32);
  const cose = encodeCoseEs256PublicKey(x, y);
  const authData = encodeAuthenticatorData(rpIdHash, flags, 4, { aaguid, credentialId, coseKeyBytes: cose });
  const attestation = encodeAttestationObject(authData);
  const parsed = parseAttestationObject(attestation).authData.publicKey!;

  const r = (bytesToUint(sha256(utf8ToBytes("webauthn-pqc-probe:ES256:r"))) % (P256_N - 1n)) + 1n;
  const sLow = (bytesToUint(sha256(utf8ToBytes("webauthn-pqc-probe:ES256:s"))) % P256_HALF_N) + 1n;
  const rBytes = uintToBytes(r, 32);
  const derLow = es256RawToDer(concatBytes(rBytes, uintToBytes(sLow, 32)));
  const derHigh = es256RawToDer(concatBytes(rBytes, uintToBytes(P256_N - sLow, 32)));
  vectors.push({
    name: "ES256",
    cose_kty: COSE_KTY_EC2,
    cose_alg: COSE_ALG_ES256,
    cose_crv: COSE_CRV_P256,
    ...common,
    sign_count: 4,
    aaguid_hex: toHex(aaguid),
    credential_id_hex: toHex(credentialId),
    cose_key_len: cose.length,
    cose_key_hex: toHex(cose),
    auth_data_len: authData.length,
    auth_data_hex: toHex(authData),
    attestation_object_len: attestation.length,
    attestation_object_hex: toHex(attestation),
    pubkey_len: parsed.pubBytes.length,
    x_hex: toHex(x),
    y_hex: toHex(y),
    sig_raw_len: 64,
    sig_der_wire_range: [8, 72],
    eip7951: {
      precompile: EIP7951_PRECOMPILE,
      gas: EIP7951_GAS,
      der_low_s_hex: toHex(derLow),
      der_low_s_len: derLow.length,
      der_high_s_hex: toHex(derHigh),
      der_high_s_len: derHigh.length,
      normalized_raw_64b_hex: toHex(es256DerToRaw(derHigh)),
    },
  });
  return {
    schema: "webauthn-pqc-cose-vectors/v1",
    standards: {
      webauthn: "W3C WebAuthn Level 3 (2026-08-25)",
      cose_pqc: "RFC 9964 (AKP kty=7; ML-DSA-44=-48, ML-DSA-65=-49, ML-DSA-87=-50)",
      cbor: "RFC 8949 Section 4.2 deterministic encoding & strict decoding",
      evm_p256: `EIP-7951 (${EIP7951_PRECOMPILE}, ${EIP7951_GAS} gas)`,
    },
    pubKeyCredParams_probe_order: [COSE_ALG_ML_DSA_65, COSE_ALG_ML_DSA_44, COSE_ALG_ML_DSA_87, COSE_ALG_ES256],
    vectors,
  };
}
