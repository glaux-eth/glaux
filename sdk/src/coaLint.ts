// SPDX-License-Identifier: MIT

/**
 * Conservation of Authority (`coa-lint` v2): exhaustive physical custody geometry simulator and
 * governance policy rotation linter.
 *
 * All evaluations are pure, deterministic and fail-closed on malformed, duplicate, empty or
 * out-of-range inputs. Physical layouts enumerate every subset of up to 16 failure domains
 * (65,536 subsets); policy rotation linting enumerates every coalition over the union of up to
 * 20 signers (1,048,576 coalitions) with exact rational Banzhaf and Shapley-Shubik power indices.
 */

import { CodecError } from "./errors.js";
import { readPlainArray, readPlainObject } from "./strict.js";

// ---------------------------------------------------------------------------------------------------------------
// Constants and public types.
// ---------------------------------------------------------------------------------------------------------------

/** Maximum number of distinct physical failure domains supported in one custody layout. */
export const COA_LINT_MAX_DOMAINS = 16;

/** Maximum number of distinct signers supported in a policy or combined policy comparison. */
export const COA_LINT_MAX_SIGNERS = 20;

/** Maximum input size accepted by the strict JSON parsers (1 MiB). */
export const COA_LINT_MAX_INPUT_BYTES = 1 << 20;

/** Maximum unsigned 64-bit weight or threshold (`2^64 - 1`). */
export const COA_LINT_MAX_U64 = (1n << 64n) - 1n;

const MAX_U32 = 0xffff_ffff;
const MAX_JSON_DEPTH = 32;
const MAX_SAFE_WEIGHT_BIGINT = BigInt(Number.MAX_SAFE_INTEGER);

/** Severity level of a structured linter finding. */
export type CoaLintSeverity = "critical" | "warning" | "info";

/** Machine-readable finding code for physical custody analysis and rotation comparison. */
export type PhysicalCustodyFindingCode =
  | "COMPROMISED_QUORUM"
  | "UNRECOVERABLE"
  | "SINGLE_POINT_OF_FAILURE"
  | "SINGLE_POINT_OF_COMPROMISE"
  | "FURTHER_SINGLE_POINT_OF_COMPROMISE"
  | "REUSED_EXPOSED_KEYS"
  | "REUSED_EXPOSED_SHARES";

/** Machine-readable finding code for governance policy rotation linting. */
export type PolicyRotationFindingCode =
  | "DEADLOCK"
  | "UNINTENDED_GAIN"
  | "AVAILABILITY_FLOOR_VIOLATED"
  | "WEIGHT_ESCALATION";

/** Structured diagnostic emitted by `analyzePhysicalCustody`, `comparePhysicalCustody`, and `lintPolicyRotation`. */
export interface CoaLintFinding<Code extends string = string> {
  readonly code: Code;
  readonly severity: CoaLintSeverity;
  readonly message: string;
  readonly domains?: readonly string[];
  readonly keys?: readonly string[];
  readonly signers?: readonly string[];
}

/** One physical copy of a key or share, naming the domains whose loss or compromise affects it. */
export interface PhysicalCopy {
  readonly lost_with: readonly string[];
  readonly exposed_with: readonly string[];
}

/** Threshold secret-sharing group for a single logical key. */
export interface PhysicalShares {
  readonly threshold: number;
  readonly parts: Readonly<Record<string, readonly PhysicalCopy[]>>;
}

/** Storage geometry of one logical key: full copies, threshold shares, or both as alternative paths. */
export interface PhysicalKey {
  readonly copies?: readonly PhysicalCopy[];
  readonly shares?: PhysicalShares;
}

/** Complete physical custody geometry of a threshold account over 1 to 16 failure domains. */
export interface PhysicalCustodyLayout {
  readonly threshold: number;
  readonly devices?: readonly string[];
  readonly locations?: readonly string[];
  readonly cloud_accounts?: readonly string[];
  readonly keys: Readonly<Record<string, PhysicalKey>>;
}

/** Options for physical custody analysis and rotation comparison. */
export interface AnalyzePhysicalCustodyOptions {
  readonly compromisedDomains?: readonly string[];
}

/** Matching and total subset count with its percentage (`null` when `total === 0`). */
export interface PhysicalCount {
  readonly matching: number;
  readonly total: number;
  readonly percent: number | null;
}

/** Loss-survival summary row for subsets of a fixed domain cardinality. */
export interface PhysicalLossRow {
  readonly domains: number;
  readonly recoverable: number;
  readonly total: number;
  readonly percent: number | null;
}

/** Compromise-quorum summary row for subsets of a fixed domain cardinality. */
export interface PhysicalCompromiseRow {
  readonly domains: number;
  readonly reachesQuorum: number;
  readonly total: number;
  readonly percent: number | null;
}

/** Surviving keys after losing a 1- or 2-domain subset. */
export interface PhysicalLossScenario {
  readonly domains: readonly string[];
  readonly survivingKeys: readonly string[];
  readonly keyCount: number;
  readonly quorum: boolean;
}

/** Exposed keys after compromising a 1- or 2-domain subset. */
export interface PhysicalCompromiseScenario {
  readonly domains: readonly string[];
  readonly exposedKeys: readonly string[];
  readonly keyCount: number;
  readonly quorum: boolean;
}

/** Exhaustive physical custody analysis result for a single layout. */
export interface PhysicalCustodyAnalysis {
  /**
   * True only when quorum is recoverable, the declared incident does not reach quorum, no single
   * domain is a point of failure or compromise, and no single further compromise completes quorum.
   */
  readonly safe: boolean;
  readonly threshold: number;
  readonly keys: readonly string[];
  readonly domains: readonly string[];
  readonly compromisedDomains: readonly string[];
  readonly quarantinedKeys: readonly string[];
  readonly recoverable: boolean;
  readonly compromisedReachesQuorum: boolean;
  readonly furtherPointsOfCompromise: readonly string[] | null;
  readonly singlePointsOfFailure: readonly string[] | null;
  readonly singlePointsOfCompromise: readonly string[];
  readonly lossSurvival: readonly PhysicalLossRow[];
  readonly compromiseQuorum: readonly PhysicalCompromiseRow[];
  readonly allLoss: PhysicalCount;
  readonly allCompromise: PhysicalCount;
  readonly lossScenarios: readonly PhysicalLossScenario[];
  readonly compromiseScenarios: readonly PhysicalCompromiseScenario[];
  readonly findings: readonly CoaLintFinding<PhysicalCustodyFindingCode>[];
}

/** A share of a retained key that the declared incident exposed before the rotation. */
export interface ReusedExposedShare {
  readonly key: string;
  readonly share: string;
}

/** Before/after comparison of a physical custody rotation. */
export interface PhysicalCustodyComparison {
  /** True only when `after.safe` holds and no key or share ID exposed in `before` is reused in `after`. */
  readonly safe: boolean;
  readonly before: PhysicalCustodyAnalysis;
  readonly after: PhysicalCustodyAnalysis;
  /** Keys fully exposed in `before` that `after` still counts as usable. */
  readonly reusedExposedKeys: readonly string[];
  /** Exposed shares of keys that were not fully exposed in `before`, kept under the same key and share IDs. */
  readonly reusedExposedShares: readonly ReusedExposedShare[];
  readonly findings: readonly CoaLintFinding<PhysicalCustodyFindingCode>[];
}

/** Weighted threshold governance policy with optional veto sets. */
export interface GovernancePolicy {
  readonly signers: readonly string[];
  readonly weights?: Readonly<Record<string, number | bigint>>;
  readonly threshold: number | bigint;
  readonly veto_sets?: readonly (readonly string[])[];
}

/** Declares that signer `to` in the proposed policy is the same person as `from` in the old policy. */
export interface PolicySignerRename {
  readonly from: string;
  readonly to: string;
}

/** Options for `lintPolicyRotation`. */
export interface LintPolicyRotationOptions {
  readonly renames?: readonly PolicySignerRename[];
  readonly allowGains?: readonly (readonly string[])[];
  readonly minAvailabilityLoss?: number;
}

/** Exact rational fraction reduced to lowest terms. */
export interface ExactRatio {
  readonly numerator: bigint;
  readonly denominator: bigint;
  readonly text: string;
  readonly percent: number;
}

/** Verdict of a governance policy rotation comparison. */
export type PolicyRotationVerdict = "pass" | "unintended_gain" | "availability_floor" | "deadlock";

/** Aggregate statistics for one side (`before` or `after`) of a policy rotation comparison. */
export interface PolicySideSummary {
  readonly threshold: bigint;
  readonly totalWeight: bigint;
  readonly weights: readonly bigint[];
  readonly winning: number;
  readonly minimalWinning: number;
  readonly minimalMasks: readonly number[];
  readonly minSigners: number | null;
  readonly minBlockers: number;
  readonly maxToleratedLosses: number | null;
  readonly deadlocked: boolean;
}

/** Voting-power metrics for one signer on one side of a policy comparison. */
export interface SignerPowerMetric {
  readonly weight: bigint;
  readonly swings: number;
  readonly pivots: bigint;
  readonly banzhaf: ExactRatio;
  readonly shapley: ExactRatio;
}

/** Before/after power-index comparison for a single signer. */
export interface SignerPowerComparison {
  readonly id: string;
  readonly before: SignerPowerMetric;
  readonly after: SignerPowerMetric;
}

/** Signer whose weight increased (including newly added signers with positive weight). */
export interface WeightEscalation {
  readonly id: string;
  readonly before: bigint;
  readonly after: bigint;
}

/** Minimal coalition that newly gains quorum under the proposed policy. */
export interface GainedCoalition {
  readonly members: readonly string[];
  readonly allowed: boolean;
}

/** Availability floor requirement and pass/fail status. */
export interface AvailabilityFloorReport {
  readonly required: number | null;
  readonly explicit: boolean;
  readonly violated: boolean;
}

/** Complete result of comparing two governance policies over every coalition. */
export interface PolicyRotationReport {
  /** True only when `verdict === "pass"`. */
  readonly safe: boolean;
  readonly verdict: PolicyRotationVerdict;
  readonly exitCode: 0 | 1 | 3;
  readonly signers: readonly string[];
  readonly before: PolicySideSummary;
  readonly after: PolicySideSummary;
  readonly availabilityFloor: AvailabilityFloorReport;
  readonly gainedTotal: number;
  readonly unintendedTotal: number;
  readonly lostTotal: number;
  readonly minimalGained: readonly GainedCoalition[];
  readonly minimalLost: readonly (readonly string[])[];
  readonly weightEscalations: readonly WeightEscalation[];
  readonly power: readonly SignerPowerComparison[];
  readonly findings: readonly CoaLintFinding<PolicyRotationFindingCode>[];
}

// ---------------------------------------------------------------------------------------------------------------
// Internal validation and bit helpers.
// ---------------------------------------------------------------------------------------------------------------

const LAYOUT_FIELDS: readonly string[] = ["threshold", "keys", "devices", "locations", "cloud_accounts"];
const KEY_FIELDS: readonly string[] = ["copies", "shares"];
const SHARES_FIELDS: readonly string[] = ["threshold", "parts"];
const COPY_FIELDS: readonly string[] = ["lost_with", "exposed_with"];
const PHYSICAL_OPTIONS_FIELDS: readonly string[] = ["compromisedDomains"];
const POLICY_FIELDS: readonly string[] = ["signers", "weights", "threshold", "veto_sets"];
const POLICY_OPTIONS_FIELDS: readonly string[] = ["renames", "allowGains", "minAvailabilityLoss"];
const RENAME_FIELDS: readonly string[] = ["from", "to"];

const FACTORIALS: readonly bigint[] = (() => {
  const table: bigint[] = [1n];
  for (let i = 1; i <= COA_LINT_MAX_SIGNERS; i++) {
    table.push((table[i - 1] as bigint) * BigInt(i));
  }
  return Object.freeze(table);
})();

function checkId(id: unknown, kind: string): string {
  if (typeof id !== "string") {
    // `JSON.stringify` throws a bare `TypeError` on a bigint or a cyclic object, so name only the type.
    throw new CodecError(`invalid ${kind} id: expected a string, found ${typeof id}`);
  }
  if (id.length === 0) {
    throw new CodecError(`invalid ${kind} id "": use printable ASCII without spaces, \`,\` or \`=\``);
  }
  for (let i = 0; i < id.length; i++) {
    const code = id.charCodeAt(i);
    if (code < 0x21 || code > 0x7e || code === 0x2c || code === 0x3d) {
      throw new CodecError(`invalid ${kind} id ${JSON.stringify(id)}: use printable ASCII without spaces, \`,\` or \`=\``);
    }
  }
  return id;
}

function readPlainRecord(value: unknown, name: string): readonly (readonly [string, unknown])[] {
  if (typeof value !== "object" || value === null || Array.isArray(value) || ArrayBuffer.isView(value)) {
    throw new CodecError(`${name} must be an object`);
  }
  let prototype: unknown;
  let keys: (string | symbol)[];
  try {
    prototype = Object.getPrototypeOf(value);
    keys = Reflect.ownKeys(value);
  } catch (cause) {
    throw new CodecError(`${name} must be a plain object`, { cause });
  }
  if (prototype !== Object.prototype && prototype !== null) {
    throw new CodecError(`${name} must be a plain object, not an instance of another type`);
  }
  const entries: [string, unknown][] = [];
  for (const key of keys) {
    if (typeof key === "symbol") {
      throw new CodecError(`${name} must not have a symbol key`);
    }
    let descriptor: PropertyDescriptor | undefined;
    try {
      descriptor = Object.getOwnPropertyDescriptor(value, key);
    } catch (cause) {
      throw new CodecError(`${name}.${key} could not be read`, { cause });
    }
    if (descriptor === undefined || !Object.hasOwn(descriptor, "value")) {
      throw new CodecError(`${name}.${key} must be a data property`);
    }
    entries.push([key, descriptor.value]);
  }
  return entries;
}

function readIdList(value: unknown, what: string, kind: string): string[] {
  const items = readPlainArray(value, what);
  const ids: string[] = [];
  const seen = new Set<string>();
  for (const item of items) {
    if (typeof item !== "string") {
      throw new CodecError(`${what} must hold strings`);
    }
    const id = checkId(item, kind);
    if (seen.has(id)) {
      throw new CodecError(`${what} lists ${id} twice`);
    }
    seen.add(id);
    ids.push(id);
  }
  return ids;
}

function readNonEmptyIdList(value: unknown, what: string, kind: string): string[] {
  const ids = readIdList(value, what, kind);
  if (ids.length === 0) {
    throw new CodecError(`${what} must not be empty`);
  }
  return ids;
}

function readUint64(value: unknown, what: string): bigint {
  if (typeof value === "bigint") {
    if (value < 0n || value > COA_LINT_MAX_U64) {
      throw new CodecError(`${what} must be a whole number from 0 to 2^64 - 1`);
    }
    return value;
  }
  if (typeof value === "number") {
    if (!Number.isSafeInteger(value) || value < 0) {
      throw new CodecError(`${what} must be a whole number from 0 to 2^64 - 1`);
    }
    return BigInt(value);
  }
  throw new CodecError(`${what} must be a number`);
}

function readThresholdCount(value: unknown, count: number, what: string): number {
  const parsed = readUint64(value, "threshold");
  if (parsed === 0n || parsed > BigInt(count)) {
    throw new CodecError(`${what} threshold ${parsed.toString()} must be between 1 and ${count}`);
  }
  return Number(parsed);
}

function readUint32(value: unknown, what: string): number {
  if (typeof value !== "number" || !Number.isSafeInteger(value) || value < 0 || value > MAX_U32) {
    throw new CodecError(`${what} must be a whole number from 0 to ${MAX_U32}`);
  }
  return value;
}

function popcount32(value: number): number {
  let x = value >>> 0;
  x -= (x >>> 1) & 0x5555_5555;
  x = (x & 0x3333_3333) + ((x >>> 2) & 0x3333_3333);
  return (((x + (x >>> 4)) & 0x0f0f_0f0f) * 0x0101_0101) >>> 24;
}

function reverseBits32(value: number): number {
  let x = value >>> 0;
  x = ((x & 0x5555_5555) << 1) | ((x >>> 1) & 0x5555_5555);
  x = ((x & 0x3333_3333) << 2) | ((x >>> 2) & 0x3333_3333);
  x = ((x & 0x0f0f_0f0f) << 4) | ((x >>> 4) & 0x0f0f_0f0f);
  x = ((x & 0x00ff_00ff) << 8) | ((x >>> 8) & 0x00ff_00ff);
  return ((x << 16) | (x >>> 16)) >>> 0;
}

function gcdBigInt(a: bigint, b: bigint): bigint {
  let x = a;
  let y = b;
  while (y !== 0n) {
    const next = x % y;
    x = y;
    y = next;
  }
  return x;
}

function makeRatio(num: bigint, den: bigint): ExactRatio {
  if (num === 0n || den === 0n) {
    return Object.freeze({ numerator: 0n, denominator: 1n, text: "0/1", percent: 0 });
  }
  const factor = gcdBigInt(num, den);
  const numerator = num / factor;
  const denominator = den / factor;
  return Object.freeze({
    numerator,
    denominator,
    text: `${numerator.toString()}/${denominator.toString()}`,
    percent: (100 * Number(numerator)) / Number(denominator),
  });
}

function makePhysicalCount(matching: number, total: number): PhysicalCount {
  return Object.freeze({
    matching,
    total,
    percent: total === 0 ? null : (100 * matching) / total,
  });
}

function domainNamesFromMask(domains: readonly string[], mask: number): readonly string[] {
  const out: string[] = [];
  for (let i = 0; i < domains.length; i++) {
    if ((mask & (1 << i)) !== 0) {
      out.push(domains[i] as string);
    }
  }
  return Object.freeze(out);
}

/** Decode a signer bitmask produced by `lintPolicyRotation` into signer IDs in canonical order. */
export function decodeCoalitionMask(signers: readonly string[], mask: number): readonly string[] {
  const ids = readPlainArray(signers, "signers");
  if (ids.length > COA_LINT_MAX_SIGNERS) {
    throw new CodecError(`signers has ${ids.length} entries, limit is ${COA_LINT_MAX_SIGNERS}`);
  }
  if (!Number.isSafeInteger(mask) || mask < 0 || mask >= (1 << ids.length)) {
    throw new CodecError(`mask ${String(mask)} is out of range for ${ids.length} signers`);
  }
  const out: string[] = [];
  for (let i = 0; i < ids.length; i++) {
    if (typeof ids[i] !== "string") {
      throw new CodecError("signers must hold strings");
    }
    if ((mask & (1 << i)) !== 0) {
      out.push(ids[i] as string);
    }
  }
  return Object.freeze(out);
}

// ---------------------------------------------------------------------------------------------------------------
// Strict RFC-8259 JSON parser (rejects duplicate keys, non-integer numbers where integers are required,
// trailing data, deep nesting and unpaired surrogates).
// ---------------------------------------------------------------------------------------------------------------

type StrictJsonValue =
  | { readonly kind: "literal"; readonly value: null | boolean }
  | { readonly kind: "number"; readonly raw: string }
  | { readonly kind: "string"; readonly value: string }
  | { readonly kind: "array"; readonly items: readonly StrictJsonValue[] }
  | { readonly kind: "object"; readonly fields: readonly (readonly [string, StrictJsonValue])[] };

function parseStrictJsonAst(text: string): StrictJsonValue {
  if (typeof text !== "string") {
    throw new CodecError("JSON input must be a string");
  }
  // UTF-8 is never shorter than the UTF-16 length, so refuse oversized text before encoding it.
  if (text.length > COA_LINT_MAX_INPUT_BYTES || new TextEncoder().encode(text).length > COA_LINT_MAX_INPUT_BYTES) {
    throw new CodecError("JSON input exceeds the 1 MiB limit");
  }

  let pos = 0;

  function fail(message: string): never {
    let line = 1;
    let column = 1;
    for (let i = 0; i < pos; i++) {
      if (text.charCodeAt(i) === 0x0a) {
        line += 1;
        column = 1;
      } else {
        column += 1;
      }
    }
    throw new CodecError(`line ${line}, column ${column}: ${message}`);
  }

  function skipWs(): void {
    while (pos < text.length) {
      const c = text.charCodeAt(pos);
      if (c === 0x20 || c === 0x09 || c === 0x0a || c === 0x0d) {
        pos += 1;
      } else {
        break;
      }
    }
  }

  function eat(code: number): boolean {
    if (pos < text.length && text.charCodeAt(pos) === code) {
      pos += 1;
      return true;
    }
    return false;
  }

  function hex4(): number {
    let value = 0;
    for (let i = 0; i < 4; i++) {
      if (pos >= text.length) fail("expected four hex digits");
      const c = text.charCodeAt(pos);
      let digit = -1;
      if (c >= 0x30 && c <= 0x39) digit = c - 0x30;
      else if (c >= 0x41 && c <= 0x46) digit = c - 0x41 + 10;
      else if (c >= 0x61 && c <= 0x66) digit = c - 0x61 + 10;
      if (digit < 0) fail("expected four hex digits");
      value = value * 16 + digit;
      pos += 1;
    }
    return value;
  }

  function readString(): string {
    if (!eat(0x22)) fail("expected a string");
    let out = "";
    while (pos < text.length) {
      const code = text.charCodeAt(pos);
      if (code < 0x20) fail("unescaped control character in a string");
      pos += 1;
      if (code === 0x22) return out;
      if (code === 0x5c) {
        if (pos >= text.length) fail("invalid escape");
        const esc = text.charCodeAt(pos);
        pos += 1;
        switch (esc) {
          case 0x22: out += '"'; break;
          case 0x5c: out += "\\"; break;
          case 0x2f: out += "/"; break;
          case 0x62: out += "\b"; break;
          case 0x66: out += "\f"; break;
          case 0x6e: out += "\n"; break;
          case 0x72: out += "\r"; break;
          case 0x74: out += "\t"; break;
          case 0x75: {
            const high = hex4();
            if (high >= 0xd800 && high <= 0xdbff) {
              if (!eat(0x5c) || !eat(0x75)) fail("unpaired surrogate");
              const low = hex4();
              if (low < 0xdc00 || low > 0xdfff) fail("unpaired surrogate");
              out += String.fromCodePoint(0x10000 + ((high - 0xd800) << 10) + (low - 0xdc00));
            } else if (high >= 0xdc00 && high <= 0xdfff) {
              fail("unpaired surrogate");
            } else {
              out += String.fromCharCode(high);
            }
            break;
          }
          default:
            fail("invalid escape");
        }
      } else {
        out += String.fromCharCode(code);
      }
    }
    fail("unterminated string");
  }

  function readDigits(): void {
    const start = pos;
    while (pos < text.length) {
      const c = text.charCodeAt(pos);
      if (c >= 0x30 && c <= 0x39) pos += 1;
      else break;
    }
    if (pos === start) fail("expected a digit");
  }

  function readNumber(): StrictJsonValue {
    const start = pos;
    eat(0x2d); // '-'
    if (!eat(0x30)) {
      readDigits();
    }
    if (eat(0x2e)) {
      readDigits();
    }
    if (eat(0x65) || eat(0x45)) {
      if (!eat(0x2b)) eat(0x2d);
      readDigits();
    }
    return { kind: "number", raw: text.slice(start, pos) };
  }

  function readValue(depth: number): StrictJsonValue {
    if (depth > MAX_JSON_DEPTH) fail("nested too deeply");
    const c = text.charCodeAt(pos);
    if (c === 0x7b) {
      pos += 1;
      const fields: [string, StrictJsonValue][] = [];
      const seen = new Set<string>();
      skipWs();
      if (eat(0x7d)) return { kind: "object", fields };
      for (;;) {
        skipWs();
        const key = readString();
        if (seen.has(key)) fail(`duplicate key ${JSON.stringify(key)}`);
        seen.add(key);
        skipWs();
        if (!eat(0x3a)) fail("expected `:`");
        skipWs();
        fields.push([key, readValue(depth + 1)]);
        skipWs();
        if (eat(0x7d)) return { kind: "object", fields };
        if (!eat(0x2c)) fail("expected `,` or `}`");
      }
    }
    if (c === 0x5b) {
      pos += 1;
      const items: StrictJsonValue[] = [];
      skipWs();
      if (eat(0x5d)) return { kind: "array", items };
      for (;;) {
        skipWs();
        items.push(readValue(depth + 1));
        skipWs();
        if (eat(0x5d)) return { kind: "array", items };
        if (!eat(0x2c)) fail("expected `,` or `]`");
      }
    }
    if (c === 0x22) return { kind: "string", value: readString() };
    if (c === 0x2d || (c >= 0x30 && c <= 0x39)) return readNumber();
    if (text.startsWith("null", pos)) {
      pos += 4;
      return { kind: "literal", value: null };
    }
    if (text.startsWith("true", pos)) {
      pos += 4;
      return { kind: "literal", value: true };
    }
    if (text.startsWith("false", pos)) {
      pos += 5;
      return { kind: "literal", value: false };
    }
    fail("expected a JSON value");
  }

  skipWs();
  const root = readValue(0);
  skipWs();
  if (pos !== text.length) fail("unexpected data after the JSON value");
  return root;
}

/** A canonical decimal integer of at most 20 digits, the length of `2^64 - 1`. */
const DECIMAL_UINT_RE = /^(?:0|[1-9][0-9]{0,19})$/;

function astToWholeU64(node: StrictJsonValue, what: string): bigint {
  if (node.kind !== "number") {
    throw new CodecError(`${what} must be a number`);
  }
  if (!DECIMAL_UINT_RE.test(node.raw)) {
    throw new CodecError(`${what} must be a whole number from 0 to 2^64 - 1, found ${node.raw.slice(0, 40)}`);
  }
  const value = BigInt(node.raw);
  if (value > COA_LINT_MAX_U64) {
    throw new CodecError(`${what} must be a whole number from 0 to 2^64 - 1, found ${node.raw}`);
  }
  return value;
}

function astToPlainJs(node: StrictJsonValue, requireIntegerNumbers: boolean): unknown {
  switch (node.kind) {
    case "literal":
      return node.value;
    case "string":
      return node.value;
    case "number": {
      if (requireIntegerNumbers) {
        const value = astToWholeU64(node, "number");
        return value <= MAX_SAFE_WEIGHT_BIGINT ? Number(value) : value;
      }
      return Number(node.raw);
    }
    case "array":
      return node.items.map((item) => astToPlainJs(item, requireIntegerNumbers));
    case "object": {
      const obj: Record<string, unknown> = Object.create(null) as Record<string, unknown>;
      for (const [k, v] of node.fields) {
        obj[k] = astToPlainJs(v, requireIntegerNumbers);
      }
      return obj;
    }
  }
}

/**
 * Strictly parse a physical custody layout JSON document, rejecting duplicate object keys,
 * non-integer thresholds, unknown fields, and out-of-range domain counts.
 */
export function parsePhysicalCustodyJson(text: string): PhysicalCustodyLayout {
  const ast = parseStrictJsonAst(text);
  const raw = astToPlainJs(ast, true);
  const parsed = parsePhysicalLayout(raw);
  return materializePhysicalLayout(parsed);
}

/**
 * Strictly parse a governance policy JSON document, rejecting duplicate object keys,
 * non-integer weights/thresholds, `u64` overflow, and unknown fields.
 */
export function parseGovernancePolicyJson(text: string): GovernancePolicy {
  const ast = parseStrictJsonAst(text);
  const raw = astToPlainJs(ast, true);
  const parsed = parsePolicy(raw);
  return materializePolicy(parsed);
}

// ---------------------------------------------------------------------------------------------------------------
// Physical custody engine.
// ---------------------------------------------------------------------------------------------------------------

interface ParsedCopy {
  readonly lostWith: number;
  readonly exposedWith: number;
}

interface ParsedShares {
  readonly threshold: number;
  readonly partIds: readonly string[];
  readonly parts: readonly (readonly ParsedCopy[])[];
}

interface ParsedKey {
  readonly id: string;
  readonly copies: readonly ParsedCopy[];
  readonly shares: ParsedShares | null;
}

interface ParsedPhysicalLayout {
  readonly threshold: number;
  readonly devices: readonly string[];
  readonly locations: readonly string[];
  readonly cloudAccounts: readonly string[];
  readonly domains: readonly string[];
  readonly domainIndex: ReadonlyMap<string, number>;
  readonly keys: readonly ParsedKey[];
}

function parseCopies(
  value: unknown,
  domainIndex: ReadonlyMap<string, number>,
  what: string,
): readonly ParsedCopy[] {
  const list = readPlainArray(value, what);
  if (list.length === 0) {
    throw new CodecError(`${what}: copies must not be empty`);
  }
  const out: ParsedCopy[] = [];
  for (let i = 0; i < list.length; i++) {
    const fields = readPlainObject(list[i], COPY_FIELDS, `${what}[${i}]`, "a copy");
    if (fields["lost_with"] === undefined) {
      throw new CodecError(`${what}[${i}]: missing field \`lost_with\``);
    }
    if (fields["exposed_with"] === undefined) {
      throw new CodecError(`${what}[${i}]: missing field \`exposed_with\``);
    }
    const lost = readIdList(fields["lost_with"], `${what}[${i}].lost_with`, "domain");
    if (lost.length === 0) {
      throw new CodecError(`${what}[${i}]: lost_with must name at least one domain`);
    }
    const exposed = readIdList(fields["exposed_with"], `${what}[${i}].exposed_with`, "domain");
    out.push({
      lostWith: domainMaskOf(domainIndex, lost),
      exposedWith: domainMaskOf(domainIndex, exposed),
    });
  }
  return out;
}

function domainMaskOf(domainIndex: ReadonlyMap<string, number>, ids: readonly string[]): number {
  let mask = 0;
  for (const id of ids) {
    const bit = domainIndex.get(id);
    if (bit === undefined) {
      throw new CodecError(`unknown domain ${JSON.stringify(id)}`);
    }
    mask |= 1 << bit;
  }
  return mask;
}

function parsePhysicalLayout(input: unknown): ParsedPhysicalLayout {
  const fields = readPlainObject(input, LAYOUT_FIELDS, "layout", "a physical custody layout");
  const devices: string[] = [];
  const locations: string[] = [];
  const cloudAccounts: string[] = [];
  const domains: string[] = [];
  const domainIndex = new Map<string, number>();

  const categories: readonly [string, string[]][] = [
    ["devices", devices],
    ["locations", locations],
    ["cloud_accounts", cloudAccounts],
  ];
  for (const [kind, bucket] of categories) {
    const rawList = fields[kind];
    if (rawList !== undefined) {
      for (const id of readIdList(rawList, kind, "domain")) {
        if (domainIndex.has(id)) {
          throw new CodecError(`domain ${JSON.stringify(id)} is declared twice`);
        }
        domainIndex.set(id, domains.length);
        domains.push(id);
        bucket.push(id);
      }
    }
  }
  if (domains.length < 1 || domains.length > COA_LINT_MAX_DOMAINS) {
    throw new CodecError(`expected 1 to ${COA_LINT_MAX_DOMAINS} domains, found ${domains.length}`);
  }
  if (fields["keys"] === undefined) {
    throw new CodecError("missing field `keys`");
  }
  if (fields["threshold"] === undefined) {
    throw new CodecError("missing field `threshold`");
  }
  const keyEntries = readPlainRecord(fields["keys"], "`keys`");
  const threshold = readThresholdCount(fields["threshold"], keyEntries.length, "layout");

  const keys: ParsedKey[] = [];
  for (const [rawKeyId, keyValue] of keyEntries) {
    const keyId = checkId(rawKeyId, "key");
    const keyFields = readPlainObject(keyValue, KEY_FIELDS, `key ${keyId}`, "a key");
    const copies =
      keyFields["copies"] !== undefined
        ? parseCopies(keyFields["copies"], domainIndex, `key ${keyId}.copies`)
        : [];
    let shares: ParsedShares | null = null;
    if (keyFields["shares"] !== undefined) {
      const shareFields = readPlainObject(keyFields["shares"], SHARES_FIELDS, `key ${keyId}.shares`, "shares");
      if (shareFields["parts"] === undefined) {
        throw new CodecError(`key ${keyId}: missing field \`parts\``);
      }
      if (shareFields["threshold"] === undefined) {
        throw new CodecError(`key ${keyId}: missing field \`threshold\``);
      }
      const partEntries = readPlainRecord(shareFields["parts"], `key ${keyId}.shares.parts`);
      const shareThreshold = readThresholdCount(shareFields["threshold"], partEntries.length, "shares");
      const partIds: string[] = [];
      const parts: (readonly ParsedCopy[])[] = [];
      for (const [rawPartId, partCopies] of partEntries) {
        const partId = checkId(rawPartId, "share");
        partIds.push(partId);
        parts.push(parseCopies(partCopies, domainIndex, `key ${keyId} share ${partId}`));
      }
      shares = { threshold: shareThreshold, partIds, parts };
    }
    if (copies.length === 0 && shares === null) {
      throw new CodecError(`key ${keyId}: expected at least one full copy or a set of shares`);
    }
    keys.push({ id: keyId, copies, shares });
  }

  return { threshold, devices, locations, cloudAccounts, domains, domainIndex, keys };
}

function materializePhysicalLayout(parsed: ParsedPhysicalLayout): PhysicalCustodyLayout {
  const copiesOut = (copies: readonly ParsedCopy[]): readonly PhysicalCopy[] =>
    Object.freeze(
      copies.map((copy) =>
        Object.freeze({
          lost_with: domainNamesFromMask(parsed.domains, copy.lostWith),
          exposed_with: domainNamesFromMask(parsed.domains, copy.exposedWith),
        }),
      ),
    );
  // Null prototypes: `__proto__` is a valid ID, and assigning it on an ordinary object would drop the entry.
  const keysRecord = Object.create(null) as Record<string, PhysicalKey>;
  for (const key of parsed.keys) {
    const entry: { copies?: readonly PhysicalCopy[]; shares?: PhysicalShares } = {};
    if (key.copies.length > 0) entry.copies = copiesOut(key.copies);
    if (key.shares !== null) {
      const partsRecord = Object.create(null) as Record<string, readonly PhysicalCopy[]>;
      for (let i = 0; i < key.shares.partIds.length; i++) {
        partsRecord[key.shares.partIds[i] as string] = copiesOut(key.shares.parts[i] as readonly ParsedCopy[]);
      }
      entry.shares = Object.freeze({ threshold: key.shares.threshold, parts: Object.freeze(partsRecord) });
    }
    keysRecord[key.id] = Object.freeze(entry);
  }
  const out: {
    threshold: number;
    devices?: readonly string[];
    locations?: readonly string[];
    cloud_accounts?: readonly string[];
    keys: Readonly<Record<string, PhysicalKey>>;
  } = {
    threshold: parsed.threshold,
    keys: Object.freeze(keysRecord),
  };
  if (parsed.devices.length > 0) out.devices = Object.freeze([...parsed.devices]);
  if (parsed.locations.length > 0) out.locations = Object.freeze([...parsed.locations]);
  if (parsed.cloudAccounts.length > 0) out.cloud_accounts = Object.freeze([...parsed.cloudAccounts]);
  return Object.freeze(out);
}

function keyUsable(key: ParsedKey, predicate: (copy: ParsedCopy) => boolean): boolean {
  for (const copy of key.copies) {
    if (predicate(copy)) return true;
  }
  if (key.shares !== null) {
    let availableParts = 0;
    for (const partCopies of key.shares.parts) {
      for (const copy of partCopies) {
        if (predicate(copy)) {
          availableParts += 1;
          break;
        }
      }
    }
    return availableParts >= key.shares.threshold;
  }
  return false;
}

function exposureReachesQuorum(layout: ParsedPhysicalLayout, compromisedMask: number): boolean {
  let exposedCount = 0;
  for (const key of layout.keys) {
    if (keyUsable(key, (copy) => (copy.exposedWith & compromisedMask) !== 0)) {
      exposedCount += 1;
    }
  }
  return exposedCount >= layout.threshold;
}

function furtherCompromiseMask(layout: ParsedPhysicalLayout, compromisedMask: number): number | null {
  if (exposureReachesQuorum(layout, compromisedMask)) {
    return null;
  }
  let further = 0;
  for (let i = 0; i < layout.domains.length; i++) {
    const bit = 1 << i;
    if (exposureReachesQuorum(layout, compromisedMask | bit)) {
      further |= bit;
    }
  }
  return further;
}

function simulatePhysical(layout: ParsedPhysicalLayout, compromisedMask: number): PhysicalCustodyAnalysis {
  const quarantined: boolean[] = layout.keys.map((key) =>
    keyUsable(key, (copy) => (copy.exposedWith & compromisedMask) !== 0),
  );
  const quarantinedKeys: string[] = [];
  for (let i = 0; i < layout.keys.length; i++) {
    if (quarantined[i]) {
      quarantinedKeys.push((layout.keys[i] as ParsedKey).id);
    }
  }

  const furtherMask = furtherCompromiseMask(layout, compromisedMask);
  const compromisedReachesQuorum = furtherMask === null;
  const furtherPointsOfCompromise =
    furtherMask === null ? null : domainNamesFromMask(layout.domains, furtherMask);

  const lossMatch = [0, 0, 0, 0];
  const lossTotal = [0, 0, 0, 0];
  const expMatch = [0, 0, 0];
  const expTotal = [0, 0, 0];
  let allLossMatch = 0;
  let allLossTotal = 0;
  let allExpMatch = 0;
  let allExpTotal = 0;

  const lossScenarios1: PhysicalLossScenario[] = [];
  const lossScenarios2: PhysicalLossScenario[] = [];
  const expScenarios1: PhysicalCompromiseScenario[] = [];
  const expScenarios2: PhysicalCompromiseScenario[] = [];

  const totalSubsets = 1 << layout.domains.length;
  for (let mask = 0; mask < totalSubsets; mask++) {
    const size = popcount32(mask);
    if (size === 1 || size === 2) {
      const survivingKeys: string[] = [];
      const exposedKeys: string[] = [];
      for (let i = 0; i < layout.keys.length; i++) {
        const key = layout.keys[i] as ParsedKey;
        if (!quarantined[i] && keyUsable(key, (copy) => (copy.lostWith & mask) === 0)) {
          survivingKeys.push(key.id);
        }
        if (keyUsable(key, (copy) => (copy.exposedWith & mask) !== 0)) {
          exposedKeys.push(key.id);
        }
      }
      const recovered = survivingKeys.length >= layout.threshold;
      const reached = exposedKeys.length >= layout.threshold;
      const domains = domainNamesFromMask(layout.domains, mask);
      const lossCase: PhysicalLossScenario = Object.freeze({
        domains,
        survivingKeys: Object.freeze(survivingKeys),
        keyCount: survivingKeys.length,
        quorum: recovered,
      });
      const expCase: PhysicalCompromiseScenario = Object.freeze({
        domains,
        exposedKeys: Object.freeze(exposedKeys),
        keyCount: exposedKeys.length,
        quorum: reached,
      });
      if (size === 1) {
        lossScenarios1.push(lossCase);
        expScenarios1.push(expCase);
      } else {
        lossScenarios2.push(lossCase);
        expScenarios2.push(expCase);
      }
      allLossTotal += 1;
      allExpTotal += 1;
      if (recovered) allLossMatch += 1;
      if (reached) allExpMatch += 1;
      lossTotal[size] = (lossTotal[size] as number) + 1;
      if (recovered) lossMatch[size] = (lossMatch[size] as number) + 1;
      expTotal[size] = (expTotal[size] as number) + 1;
      if (reached) expMatch[size] = (expMatch[size] as number) + 1;
    } else {
      let survivingCount = 0;
      let exposedCount = 0;
      for (let i = 0; i < layout.keys.length; i++) {
        const key = layout.keys[i] as ParsedKey;
        if (!quarantined[i] && keyUsable(key, (copy) => (copy.lostWith & mask) === 0)) {
          survivingCount += 1;
        }
        if (keyUsable(key, (copy) => (copy.exposedWith & mask) !== 0)) {
          exposedCount += 1;
        }
      }
      const recovered = survivingCount >= layout.threshold;
      const reached = exposedCount >= layout.threshold;
      allLossTotal += 1;
      allExpTotal += 1;
      if (recovered) allLossMatch += 1;
      if (reached) allExpMatch += 1;
      if (size < 4) {
        lossTotal[size] = (lossTotal[size] as number) + 1;
        if (recovered) lossMatch[size] = (lossMatch[size] as number) + 1;
      }
      if (size < 3) {
        expTotal[size] = (expTotal[size] as number) + 1;
        if (reached) expMatch[size] = (expMatch[size] as number) + 1;
      }
    }
  }

  const recoverable = (lossMatch[0] as number) !== 0;
  const singlePointsOfFailure: readonly string[] | null = recoverable
    ? Object.freeze(lossScenarios1.filter((s) => !s.quorum).flatMap((s) => s.domains))
    : null;
  const singlePointsOfCompromise: readonly string[] = Object.freeze(
    expScenarios1.filter((s) => s.quorum).flatMap((s) => s.domains),
  );

  const compromisedDomains = domainNamesFromMask(layout.domains, compromisedMask);
  const findings: CoaLintFinding<PhysicalCustodyFindingCode>[] = [];

  if (compromisedReachesQuorum) {
    findings.push(
      Object.freeze({
        code: "COMPROMISED_QUORUM",
        severity: "critical",
        message: `Declared compromise (${compromisedDomains.join(", ")}) already reaches quorum (${quarantinedKeys.join(", ")}).`,
        domains: compromisedDomains,
        keys: Object.freeze([...quarantinedKeys]),
      }),
    );
  }
  if (!recoverable) {
    findings.push(
      Object.freeze({
        code: "UNRECOVERABLE",
        severity: "critical",
        message: "Quorum is unreachable even with zero additional domain losses.",
        keys: Object.freeze([...quarantinedKeys]),
      }),
    );
  }
  if (singlePointsOfFailure !== null && singlePointsOfFailure.length > 0) {
    findings.push(
      Object.freeze({
        code: "SINGLE_POINT_OF_FAILURE",
        severity: "critical",
        message: `Losing a single domain breaks recovery: ${singlePointsOfFailure.join(", ")}.`,
        domains: singlePointsOfFailure,
      }),
    );
  }
  if (singlePointsOfCompromise.length > 0) {
    findings.push(
      Object.freeze({
        code: "SINGLE_POINT_OF_COMPROMISE",
        severity: "critical",
        message: `Compromising a single domain reaches quorum: ${singlePointsOfCompromise.join(", ")}.`,
        domains: singlePointsOfCompromise,
      }),
    );
  }
  if (compromisedMask !== 0 && furtherPointsOfCompromise !== null && furtherPointsOfCompromise.length > 0) {
    findings.push(
      Object.freeze({
        code: "FURTHER_SINGLE_POINT_OF_COMPROMISE",
        severity: "warning",
        message: `After the declared incident, one additional compromised domain reaches quorum: ${furtherPointsOfCompromise.join(", ")}.`,
        domains: furtherPointsOfCompromise,
      }),
    );
  }

  const hasFurtherRisk =
    compromisedMask !== 0 && furtherPointsOfCompromise !== null && furtherPointsOfCompromise.length > 0;
  const safe =
    recoverable &&
    !compromisedReachesQuorum &&
    singlePointsOfFailure !== null &&
    singlePointsOfFailure.length === 0 &&
    singlePointsOfCompromise.length === 0 &&
    !hasFurtherRisk;

  const lossSurvival: PhysicalLossRow[] = [0, 1, 2, 3].map((size) => {
    const count = makePhysicalCount(lossMatch[size] as number, lossTotal[size] as number);
    return Object.freeze({
      domains: size,
      recoverable: count.matching,
      total: count.total,
      percent: count.percent,
    });
  });

  const compromiseQuorum: PhysicalCompromiseRow[] = [1, 2].map((size) => {
    const count = makePhysicalCount(expMatch[size] as number, expTotal[size] as number);
    return Object.freeze({
      domains: size,
      reachesQuorum: count.matching,
      total: count.total,
      percent: count.percent,
    });
  });

  return Object.freeze({
    safe,
    threshold: layout.threshold,
    keys: Object.freeze(layout.keys.map((k) => k.id)),
    domains: Object.freeze([...layout.domains]),
    compromisedDomains,
    quarantinedKeys: Object.freeze(quarantinedKeys),
    recoverable,
    compromisedReachesQuorum,
    furtherPointsOfCompromise,
    singlePointsOfFailure,
    singlePointsOfCompromise,
    lossSurvival: Object.freeze(lossSurvival),
    compromiseQuorum: Object.freeze(compromiseQuorum),
    allLoss: makePhysicalCount(allLossMatch, allLossTotal),
    allCompromise: makePhysicalCount(allExpMatch, allExpTotal),
    lossScenarios: Object.freeze([...lossScenarios1, ...lossScenarios2]),
    compromiseScenarios: Object.freeze([...expScenarios1, ...expScenarios2]),
    findings: Object.freeze(findings),
  });
}

function readCompromisedOption(options: AnalyzePhysicalCustodyOptions | undefined): readonly string[] {
  if (options === undefined) return [];
  const fields = readPlainObject(options, PHYSICAL_OPTIONS_FIELDS, "options", "physical custody options");
  if (fields["compromisedDomains"] === undefined) return [];
  const raw = readPlainArray(fields["compromisedDomains"], "options.compromisedDomains");
  const out: string[] = [];
  for (const item of raw) {
    if (typeof item !== "string") {
      throw new CodecError("options.compromisedDomains must hold strings");
    }
    out.push(checkId(item, "domain"));
  }
  return out;
}

/**
 * Exhaustively analyze a physical custody layout over all `2^D` failure-domain subsets (`1 <= D <= 16`).
 *
 * Returns `safe: false` and structured `findings` whenever quorum is unreachable, a single domain is a
 * point of failure or compromise, or a declared incident reaches or sits one domain away from quorum.
 */
export function analyzePhysicalCustody(
  layout: PhysicalCustodyLayout,
  options?: AnalyzePhysicalCustodyOptions,
): PhysicalCustodyAnalysis {
  const parsed = parsePhysicalLayout(layout);
  const compromisedList = readCompromisedOption(options);
  let compromisedMask = 0;
  for (const domain of compromisedList) {
    const bit = parsed.domainIndex.get(domain);
    if (bit === undefined) {
      throw new CodecError(`compromisedDomains: unknown domain ${JSON.stringify(domain)}`);
    }
    compromisedMask |= 1 << bit;
  }
  return simulatePhysical(parsed, compromisedMask);
}

/**
 * Shares exposed by the incident in `before` that `after` keeps under the same key and share IDs without counting
 * them as exposed. Fully exposed keys are left to `reusedExposedKeys`.
 */
function findReusedExposedShares(
  before: ParsedPhysicalLayout,
  beforeMask: number,
  after: ParsedPhysicalLayout,
  afterMask: number,
): readonly ReusedExposedShare[] {
  const exposedBefore = (copy: ParsedCopy): boolean => (copy.exposedWith & beforeMask) !== 0;
  const exposedAfter = (copy: ParsedCopy): boolean => (copy.exposedWith & afterMask) !== 0;
  const beforeKeys = new Map(before.keys.map((key) => [key.id, key] as const));
  const out: ReusedExposedShare[] = [];
  for (const key of after.keys) {
    const previous = beforeKeys.get(key.id);
    if (previous === undefined || previous.shares === null || key.shares === null) continue;
    if (keyUsable(previous, exposedBefore)) continue;
    const { partIds, parts } = previous.shares;
    const exposedIds = new Set(partIds.filter((_, i) => (parts[i] as readonly ParsedCopy[]).some(exposedBefore)));
    for (let i = 0; i < key.shares.partIds.length; i++) {
      const share = key.shares.partIds[i] as string;
      if (exposedIds.has(share) && !(key.shares.parts[i] as readonly ParsedCopy[]).some(exposedAfter)) {
        out.push(Object.freeze({ key: key.id, share }));
      }
    }
  }
  return Object.freeze(out);
}

/**
 * Compare a physical custody layout before and after rotation under optional declared incident domains.
 *
 * Flags `REUSED_EXPOSED_KEYS` whenever a key ID exposed by the incident in `before` is still counted as
 * usable in `after`: moving an exposed key to a new location does not end the exposure. Flags
 * `REUSED_EXPOSED_SHARES` when a key was only partly exposed but keeps an exposed share. Give a key or a share a
 * new ID only when the secret itself was replaced.
 */
export function comparePhysicalCustody(
  before: PhysicalCustodyLayout,
  after: PhysicalCustodyLayout,
  options?: AnalyzePhysicalCustodyOptions,
): PhysicalCustodyComparison {
  const parsedBefore = parsePhysicalLayout(before);
  const parsedAfter = parsePhysicalLayout(after);
  const compromisedList = readCompromisedOption(options);

  let beforeMask = 0;
  let afterMask = 0;
  for (const domain of compromisedList) {
    const b = parsedBefore.domainIndex.get(domain);
    const a = parsedAfter.domainIndex.get(domain);
    if (b === undefined && a === undefined) {
      throw new CodecError(`compromisedDomains: unknown domain ${JSON.stringify(domain)}`);
    }
    if (b !== undefined) beforeMask |= 1 << b;
    if (a !== undefined) afterMask |= 1 << a;
  }

  const beforeResult = simulatePhysical(parsedBefore, beforeMask);
  const afterResult = simulatePhysical(parsedAfter, afterMask);

  const afterKeySet = new Set(afterResult.keys);
  const afterQuarantinedSet = new Set(afterResult.quarantinedKeys);
  const reusedExposedKeys = beforeResult.quarantinedKeys.filter(
    (id) => afterKeySet.has(id) && !afterQuarantinedSet.has(id),
  );

  const findings: CoaLintFinding<PhysicalCustodyFindingCode>[] = [...afterResult.findings];
  if (reusedExposedKeys.length > 0) {
    findings.push(
      Object.freeze({
        code: "REUSED_EXPOSED_KEYS",
        severity: "critical",
        message: `Key IDs exposed before rotation are still counted in the new layout: ${reusedExposedKeys.join(", ")}. Moving an exposed key does not make it safe.`,
        keys: Object.freeze([...reusedExposedKeys]),
      }),
    );
  }
  const reusedExposedShares = findReusedExposedShares(parsedBefore, beforeMask, parsedAfter, afterMask);
  if (reusedExposedShares.length > 0) {
    findings.push(
      Object.freeze({
        code: "REUSED_EXPOSED_SHARES",
        severity: "warning",
        message: `Shares exposed before rotation are kept in the new layout: ${reusedExposedShares.map((s) => `${s.share} of ${s.key}`).join(", ")}. They still count toward the share threshold of an attacker.`,
        keys: Object.freeze([...new Set(reusedExposedShares.map((s) => s.key))]),
      }),
    );
  }

  return Object.freeze({
    safe: afterResult.safe && reusedExposedKeys.length === 0 && reusedExposedShares.length === 0,
    before: beforeResult,
    after: afterResult,
    reusedExposedKeys: Object.freeze(reusedExposedKeys),
    reusedExposedShares,
    findings: Object.freeze(findings),
  });
}

// ---------------------------------------------------------------------------------------------------------------
// Governance policy rotation linter.
// ---------------------------------------------------------------------------------------------------------------

interface ParsedSigner {
  id: string;
  readonly weight: bigint;
}

interface ParsedPolicy {
  readonly signers: ParsedSigner[];
  readonly threshold: bigint;
  readonly vetoSets: string[][];
}

function parsePolicy(input: unknown, label = "policy"): ParsedPolicy {
  const fields = readPlainObject(input, POLICY_FIELDS, label, "a governance policy");
  if (fields["signers"] === undefined) {
    throw new CodecError(`${label}: missing field \`signers\``);
  }
  if (fields["threshold"] === undefined) {
    throw new CodecError(`${label}: missing field \`threshold\``);
  }
  const ids = readNonEmptyIdList(fields["signers"], "`signers`", "signer");
  if (ids.length > COA_LINT_MAX_SIGNERS) {
    throw new CodecError(`${ids.length} signers, but the limit is ${COA_LINT_MAX_SIGNERS}`);
  }
  const idSet = new Set(ids);

  let weights: bigint[];
  if (fields["weights"] !== undefined) {
    const entries = readPlainRecord(fields["weights"], "`weights`");
    const weightMap = new Map<string, bigint>();
    for (const [id, rawWeight] of entries) {
      if (!idSet.has(id)) {
        throw new CodecError(`\`weights\` names ${JSON.stringify(id)}, who is not a signer`);
      }
      weightMap.set(id, readUint64(rawWeight, `the weight of ${id}`));
    }
    weights = ids.map((id) => {
      const w = weightMap.get(id);
      if (w === undefined) {
        throw new CodecError(`\`weights\` has no entry for ${id}`);
      }
      return w;
    });
  } else {
    weights = ids.map(() => 1n);
  }

  let totalWeight = 0n;
  for (const w of weights) {
    totalWeight += w;
    if (totalWeight > COA_LINT_MAX_U64) {
      throw new CodecError("the total weight exceeds 2^64 - 1");
    }
  }

  const threshold = readUint64(fields["threshold"], "`threshold`");
  if (threshold === 0n) {
    throw new CodecError("`threshold` must be at least 1, or nobody would need to sign");
  }

  const vetoSets: string[][] = [];
  if (fields["veto_sets"] !== undefined) {
    const rawSets = readPlainArray(fields["veto_sets"], "`veto_sets`");
    for (let i = 0; i < rawSets.length; i++) {
      const set = readNonEmptyIdList(rawSets[i], `veto_sets[${i}]`, "signer");
      for (const id of set) {
        if (!idSet.has(id)) {
          throw new CodecError(`veto set member ${id} is not a signer`);
        }
      }
      vetoSets.push(set);
    }
  }

  const signers: ParsedSigner[] = ids.map((id, i) => ({ id, weight: weights[i] as bigint }));
  return { signers, threshold, vetoSets };
}

function materializePolicy(parsed: ParsedPolicy): GovernancePolicy {
  // Null prototype: `__proto__` is a valid ID, and assigning it on an ordinary object would drop the weight.
  const weightsRecord = Object.create(null) as Record<string, number | bigint>;
  for (const s of parsed.signers) {
    weightsRecord[s.id] = s.weight <= MAX_SAFE_WEIGHT_BIGINT ? Number(s.weight) : s.weight;
  }
  const out: {
    signers: readonly string[];
    weights: Readonly<Record<string, number | bigint>>;
    threshold: number | bigint;
    veto_sets?: readonly (readonly string[])[];
  } = {
    signers: Object.freeze(parsed.signers.map((s) => s.id)),
    weights: Object.freeze(weightsRecord),
    threshold: parsed.threshold <= MAX_SAFE_WEIGHT_BIGINT ? Number(parsed.threshold) : parsed.threshold,
  };
  if (parsed.vetoSets.length > 0) {
    out.veto_sets = Object.freeze(parsed.vetoSets.map((set) => Object.freeze([...set])));
  }
  return Object.freeze(out);
}

function policyHas(policy: ParsedPolicy, id: string): boolean {
  return policy.signers.some((s) => s.id === id);
}

function applyRename(before: ParsedPolicy, after: ParsedPolicy, oldId: string, newId: string): void {
  if (!policyHas(before, oldId) || policyHas(after, oldId)) {
    throw new CodecError(
      `rename ${oldId}=${newId}: ${oldId} must be a signer before the change and not after it`,
    );
  }
  if (policyHas(before, newId) || !policyHas(after, newId)) {
    throw new CodecError(
      `rename ${oldId}=${newId}: ${newId} must be a signer after the change and not before it`,
    );
  }
  for (const signer of after.signers) {
    if (signer.id === newId) signer.id = oldId;
  }
  for (const set of after.vetoSets) {
    for (let i = 0; i < set.length; i++) {
      if (set[i] === newId) set[i] = oldId;
    }
  }
}

function maskOfSigners(signerIndex: ReadonlyMap<string, number>, ids: readonly string[], context: string): number {
  let mask = 0;
  for (const id of ids) {
    const pos = signerIndex.get(id);
    if (pos === undefined) {
      throw new CodecError(`${context}: ${JSON.stringify(id)} is not a signer in either policy`);
    }
    mask |= 1 << pos;
  }
  return mask;
}

interface EvaluatedSide {
  readonly summary: PolicySideSummary;
  readonly swings: readonly number[];
  readonly pivots: readonly bigint[];
  readonly banzhaf: readonly ExactRatio[];
  readonly shapley: readonly ExactRatio[];
  readonly wins: Uint8Array;
}

function evaluateSide(
  signers: readonly string[],
  signerIndex: ReadonlyMap<string, number>,
  policy: ParsedPolicy,
): EvaluatedSide {
  const n = signers.length;
  const weightMap = new Map<string, bigint>();
  for (const s of policy.signers) {
    weightMap.set(s.id, s.weight);
  }
  const weights: bigint[] = signers.map((id) => weightMap.get(id) ?? 0n);
  let totalWeight = 0n;
  for (const w of weights) totalWeight += w;

  const vetoes: number[] = policy.vetoSets.map((set) => maskOfSigners(signerIndex, set, "veto_sets"));
  const vetoCount = vetoes.length;

  const totalMasks = 1 << n;
  const everyone = totalMasks - 1;
  const wins = new Uint8Array(totalMasks);

  if (totalWeight <= MAX_SAFE_WEIGHT_BIGINT && policy.threshold <= MAX_SAFE_WEIGHT_BIGINT) {
    const thresholdNum = Number(policy.threshold);
    const weightsNum = weights.map((w) => Number(w));
    const sums = new Float64Array(totalMasks);
    for (let mask = 1; mask <= everyone; mask++) {
      const lsb = mask & -mask;
      const idx = 31 - Math.clz32(lsb);
      const sum = (sums[mask ^ lsb] as number) + (weightsNum[idx] as number);
      sums[mask] = sum;
      if (sum >= thresholdNum) {
        let ok = true;
        for (let v = 0; v < vetoCount; v++) {
          if ((mask & (vetoes[v] as number)) === 0) {
            ok = false;
            break;
          }
        }
        if (ok) wins[mask] = 1;
      }
    }
  } else {
    const sums = new BigUint64Array(totalMasks);
    const thresholdBig = policy.threshold;
    for (let mask = 1; mask <= everyone; mask++) {
      const lsb = mask & -mask;
      const idx = 31 - Math.clz32(lsb);
      const sum = (sums[mask ^ lsb] as bigint) + (weights[idx] as bigint);
      sums[mask] = sum;
      if (sum >= thresholdBig) {
        let ok = true;
        for (let v = 0; v < vetoCount; v++) {
          if ((mask & (vetoes[v] as number)) === 0) {
            ok = false;
            break;
          }
        }
        if (ok) wins[mask] = 1;
      }
    }
  }

  let winning = 0;
  let largestLoser = 0;
  const minimal: number[] = [];
  const swings = new Int32Array(n);
  const stride = n + 1;
  // Number of critical winning coalitions of exact size `s` for signer `i` (max C(19, 9) = 92,378).
  const criticalBySize = new Int32Array(n * stride);

  for (let mask = 1; mask <= everyone; mask++) {
    const size = popcount32(mask);
    if (wins[mask] === 0) {
      if (size > largestLoser) largestLoser = size;
      continue;
    }
    winning += 1;
    let critical = 0;
    let bits = mask;
    while (bits !== 0) {
      const lsb = bits & -bits;
      const i = 31 - Math.clz32(lsb);
      if (wins[mask ^ lsb] === 0) {
        critical += 1;
        swings[i] = (swings[i] as number) + 1;
        const slot = i * stride + size;
        criticalBySize[slot] = (criticalBySize[slot] as number) + 1;
      }
      bits ^= lsb;
    }
    if (critical === size) {
      minimal.push(mask);
    }
  }

  minimal.sort((a, b) => {
    const diff = popcount32(a) - popcount32(b);
    if (diff !== 0) return diff;
    return reverseBits32(b) - reverseBits32(a);
  });

  const ordersBySize: bigint[] = new Array<bigint>(n + 1).fill(0n);
  for (let size = 1; size <= n; size++) {
    ordersBySize[size] = (FACTORIALS[size - 1] as bigint) * (FACTORIALS[n - size] as bigint);
  }

  const pivots: bigint[] = new Array<bigint>(n).fill(0n);
  let totalSwings = 0n;
  let totalPivots = 0n;
  for (let i = 0; i < n; i++) {
    totalSwings += BigInt(swings[i] as number);
    let p = 0n;
    const base = i * stride;
    for (let size = 1; size <= n; size++) {
      const count = criticalBySize[base + size] as number;
      if (count !== 0) {
        p += BigInt(count) * (ordersBySize[size] as bigint);
      }
    }
    pivots[i] = p;
    totalPivots += p;
  }

  const banzhaf: ExactRatio[] = [];
  const shapley: ExactRatio[] = [];
  for (let i = 0; i < n; i++) {
    banzhaf.push(makeRatio(BigInt(swings[i] as number), totalSwings));
    shapley.push(makeRatio(pivots[i] as bigint, totalPivots));
  }

  const minBlockers = n - largestLoser;
  const minSigners = minimal.length > 0 ? popcount32(minimal[0] as number) : null;
  const maxToleratedLosses = minBlockers > 0 ? minBlockers - 1 : null;

  const summary: PolicySideSummary = Object.freeze({
    threshold: policy.threshold,
    totalWeight,
    weights: Object.freeze(weights),
    winning,
    minimalWinning: minimal.length,
    minimalMasks: Object.freeze(minimal),
    minSigners,
    minBlockers,
    maxToleratedLosses,
    deadlocked: winning === 0,
  });

  return {
    summary,
    swings: Array.from(swings),
    pivots,
    banzhaf,
    shapley,
    wins,
  };
}

/**
 * Exhaustively compare two governance policies over every coalition of their combined signers
 * (up to 20 signers), checking for deadlock, unintended quorum gains, weight escalations, and
 * availability-floor regressions.
 */
export function lintPolicyRotation(
  before: GovernancePolicy,
  after: GovernancePolicy,
  options?: LintPolicyRotationOptions,
): PolicyRotationReport {
  const parsedBefore = parsePolicy(before, "before");
  const parsedAfter = parsePolicy(after, "after");

  let renames: readonly PolicySignerRename[] = [];
  let allowGainsInput: readonly (readonly string[])[] = [];
  let minAvailabilityLoss: number | undefined;

  if (options !== undefined) {
    const optFields = readPlainObject(options, POLICY_OPTIONS_FIELDS, "options", "policy rotation options");
    if (optFields["renames"] !== undefined) {
      const rawRenames = readPlainArray(optFields["renames"], "options.renames");
      renames = rawRenames.map((item, i) => {
        const pair = readPlainObject(item, RENAME_FIELDS, `options.renames[${i}]`, "a signer rename");
        const from = checkId(pair["from"], "signer");
        const to = checkId(pair["to"], "signer");
        return { from, to };
      });
    }
    if (optFields["allowGains"] !== undefined) {
      const rawAllowed = readPlainArray(optFields["allowGains"], "options.allowGains");
      allowGainsInput = rawAllowed.map((entry, i) =>
        readNonEmptyIdList(entry, `options.allowGains[${i}]`, "signer"),
      );
    }
    if (optFields["minAvailabilityLoss"] !== undefined) {
      minAvailabilityLoss = readUint32(optFields["minAvailabilityLoss"], "options.minAvailabilityLoss");
    }
  }

  for (const { from, to } of renames) {
    applyRename(parsedBefore, parsedAfter, from, to);
  }

  const signers: string[] = parsedBefore.signers.map((s) => s.id);
  const signerIndex = new Map<string, number>();
  for (let i = 0; i < signers.length; i++) {
    signerIndex.set(signers[i] as string, i);
  }
  for (const signer of parsedAfter.signers) {
    if (!signerIndex.has(signer.id)) {
      signerIndex.set(signer.id, signers.length);
      signers.push(signer.id);
    }
  }
  if (signers.length > COA_LINT_MAX_SIGNERS) {
    throw new CodecError(
      `the two policies name ${signers.length} different signers, but the limit is ${COA_LINT_MAX_SIGNERS}`,
    );
  }

  // Renamed signers are compared under their old ID. allowGains accepts either one.
  const aliases = new Map(renames.map(({ from, to }) => [to, from] as const));
  const allowedMasks: number[] = allowGainsInput.map((ids, i) => {
    const canonical = ids.map((id) => aliases.get(id) ?? id);
    if (new Set(canonical).size !== canonical.length) {
      throw new CodecError(`options.allowGains[${i}] lists one renamed signer under both IDs`);
    }
    return maskOfSigners(signerIndex, canonical, "allowGains");
  });
  const isAllowed = (mask: number): boolean => {
    for (const allowed of allowedMasks) {
      if ((mask & allowed) === allowed) return true;
    }
    return false;
  };

  const beforeSide = evaluateSide(signers, signerIndex, parsedBefore);
  const afterSide = evaluateSide(signers, signerIndex, parsedAfter);

  const gainedMasks = afterSide.summary.minimalMasks.filter((mask) => beforeSide.wins[mask] === 0);
  const lostMasks = beforeSide.summary.minimalMasks.filter((mask) => afterSide.wins[mask] === 0);

  let gainedTotal = 0;
  let unintendedTotal = 0;
  let lostTotal = 0;
  const everyone = (1 << signers.length) - 1;
  for (let mask = 1; mask <= everyone; mask++) {
    const bWin = beforeSide.wins[mask] !== 0;
    const aWin = afterSide.wins[mask] !== 0;
    if (!bWin && aWin) {
      gainedTotal += 1;
      if (!isAllowed(mask)) unintendedTotal += 1;
    } else if (bWin && !aWin) {
      lostTotal += 1;
    }
  }

  const requiredFloor =
    minAvailabilityLoss !== undefined ? minAvailabilityLoss : beforeSide.summary.maxToleratedLosses;
  const violatedFloor =
    requiredFloor !== null &&
    (afterSide.summary.maxToleratedLosses === null || afterSide.summary.maxToleratedLosses < requiredFloor);

  const verdict: PolicyRotationVerdict = afterSide.summary.deadlocked
    ? "deadlock"
    : unintendedTotal > 0
      ? "unintended_gain"
      : violatedFloor
        ? "availability_floor"
        : "pass";

  const exitCode: 0 | 1 | 3 = verdict === "deadlock" ? 3 : verdict === "pass" ? 0 : 1;

  const weightEscalations: WeightEscalation[] = [];
  for (let i = 0; i < signers.length; i++) {
    const bWeight = beforeSide.summary.weights[i] as bigint;
    const aWeight = afterSide.summary.weights[i] as bigint;
    if (aWeight > bWeight) {
      weightEscalations.push(
        Object.freeze({
          id: signers[i] as string,
          before: bWeight,
          after: aWeight,
        }),
      );
    }
  }

  const namesOf = (mask: number): readonly string[] => {
    const members: string[] = [];
    for (let i = 0; i < signers.length; i++) {
      if ((mask & (1 << i)) !== 0) members.push(signers[i] as string);
    }
    return Object.freeze(members);
  };

  const minimalGained: GainedCoalition[] = gainedMasks.map((mask) =>
    Object.freeze({
      members: namesOf(mask),
      allowed: isAllowed(mask),
    }),
  );
  const minimalLost: (readonly string[])[] = lostMasks.map((mask) => namesOf(mask));

  const power: SignerPowerComparison[] = signers.map((id, i) =>
    Object.freeze({
      id,
      before: Object.freeze({
        weight: beforeSide.summary.weights[i] as bigint,
        swings: beforeSide.swings[i] as number,
        pivots: beforeSide.pivots[i] as bigint,
        banzhaf: beforeSide.banzhaf[i] as ExactRatio,
        shapley: beforeSide.shapley[i] as ExactRatio,
      }),
      after: Object.freeze({
        weight: afterSide.summary.weights[i] as bigint,
        swings: afterSide.swings[i] as number,
        pivots: afterSide.pivots[i] as bigint,
        banzhaf: afterSide.banzhaf[i] as ExactRatio,
        shapley: afterSide.shapley[i] as ExactRatio,
      }),
    }),
  );

  const findings: CoaLintFinding<PolicyRotationFindingCode>[] = [];
  if (afterSide.summary.deadlocked) {
    findings.push(
      Object.freeze({
        code: "DEADLOCK",
        severity: "critical",
        message: "Deadlock: no coalition can reach quorum under the proposed policy.",
      }),
    );
  }
  if (unintendedTotal > 0) {
    findings.push(
      Object.freeze({
        code: "UNINTENDED_GAIN",
        severity: "critical",
        message: `${unintendedTotal} unintended coalition(s) gain quorum under the proposed policy.`,
      }),
    );
  }
  if (violatedFloor && requiredFloor !== null) {
    findings.push(
      Object.freeze({
        code: "AVAILABILITY_FLOOR_VIOLATED",
        severity: "critical",
        message: `Proposed policy tolerates ${afterSide.summary.maxToleratedLosses ?? "no"} signer losses, below the required availability floor of ${requiredFloor}.`,
      }),
    );
  }
  if (weightEscalations.length > 0) {
    findings.push(
      Object.freeze({
        code: "WEIGHT_ESCALATION",
        severity: "info",
        message: `Signer weights increased for: ${weightEscalations.map((e) => `${e.id} (${e.before.toString()} -> ${e.after.toString()})`).join(", ")}.`,
        signers: Object.freeze(weightEscalations.map((e) => e.id)),
      }),
    );
  }

  return Object.freeze({
    safe: verdict === "pass",
    verdict,
    exitCode,
    signers: Object.freeze([...signers]),
    before: beforeSide.summary,
    after: afterSide.summary,
    availabilityFloor: Object.freeze({
      required: requiredFloor,
      explicit: minAvailabilityLoss !== undefined,
      violated: violatedFloor,
    }),
    gainedTotal,
    unintendedTotal,
    lostTotal,
    minimalGained: Object.freeze(minimalGained),
    minimalLost: Object.freeze(minimalLost),
    weightEscalations: Object.freeze(weightEscalations),
    power: Object.freeze(power),
    findings: Object.freeze(findings),
  });
}
