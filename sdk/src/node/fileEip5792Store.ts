// SPDX-License-Identifier: MIT

import { createHash } from "node:crypto";
import { closeSync, constants, fstatSync, lstatSync, openSync, readFileSync, unlinkSync, writeFileSync } from "node:fs";
import { resolve } from "node:path";
import { pid } from "node:process";

import { type Hex, ADDRESS_LENGTH, WORD_LENGTH, toHex, toUint } from "../bytes.js";
import { CALLS_MAX } from "../codec/primitives.js";
import { SEL_EXEC4337, SEL_SPEND, SEL_UPDATE_SPEND } from "../constants.js";
import { spendDigest } from "../digests.js";
import {
  type Eip5792BundleRecord,
  type Eip5792BundleStore,
  type Eip5792Status,
  type GlauxEip5792Bundle,
  type GlauxEip5792NativeBundle,
  type GlauxEip5792UserOpBundle,
  EIP5792_STATUS_CONFIRMED,
  EIP5792_STATUS_OFFCHAIN_FAILURE,
  EIP5792_STATUS_PENDING,
  EIP5792_STATUS_REVERTED,
  bundleIdOf,
} from "../eip5792.js";
import { CodecError, Eip5792Error, GlauxError } from "../errors.js";
import { readPlainObject } from "../strict.js";
import { requireChainId, requireKnownFields, requireRecord, requireValidUntil } from "../support.js";
import { replace, syncDirectory } from "./fileJournal.js";

const SCHEMA = "glaux-eip5792-store/v1";
const STATUSES: readonly unknown[] = [
  EIP5792_STATUS_PENDING, EIP5792_STATUS_CONFIRMED, EIP5792_STATUS_OFFCHAIN_FAILURE, EIP5792_STATUS_REVERTED,
];
const BASE_FIELDS = [
  "id", "chainId", "account", "atomic", "callCount", "callsHash", "validUntil", "lane", "selector", "fromBlock",
];
const NATIVE_FIELDS = [...BASE_FIELDS, "txHash", "submitterAddress", "submitterPaysGas", "nonce", "digest"];
const USER_OP_FIELDS = [...BASE_FIELDS, "entryPoint", "userOpHash", "paymasterSponsored"];
/** The integers of a bundle. Chain ids and block numbers are 256 bits wide, so JSON carries them as decimal text. */
const INTEGER_FIELDS: readonly string[] = ["chainId", "validUntil", "nonce", "fromBlock"];
const DECIMAL_PATTERN = /^(?:0|[1-9][0-9]{0,77})$/;

type Records = Map<Hex, Eip5792BundleRecord>;

function requireStatus(value: unknown, name: string): Eip5792Status {
  if (!STATUSES.includes(value)) {
    throw new CodecError(`${name} must be 100, 200, 400 or 500`);
  }
  return value as Eip5792Status;
}

/** Check every field of a bundle and return a frozen copy with its fields in one fixed order. */
function canonicalBundle(value: unknown, name: string): GlauxEip5792Bundle {
  const fields = requireRecord(value, name);
  const lane = fields["lane"];
  if (lane !== "native" && lane !== "erc4337") {
    throw new CodecError(`${name}.lane must be "native" or "erc4337"`);
  }
  requireKnownFields(fields, lane === "native" ? NATIVE_FIELDS : USER_OP_FIELDS, name, `a bundle of the ${lane} lane`);
  const word = (field: string): Hex => toHex(fields[field], `${name}.${field}`, WORD_LENGTH);
  const address = (field: string): Hex => toHex(fields[field], `${name}.${field}`, ADDRESS_LENGTH);
  if (fields["atomic"] !== true) {
    throw new CodecError(`${name}.atomic must be true`);
  }
  const callCount = Number(toUint(fields["callCount"], 8, `${name}.callCount`));
  if (callCount === 0 || callCount > CALLS_MAX) {
    throw new CodecError(`${name}.callCount must be from 1 to ${CALLS_MAX}`);
  }
  const base = {
    id: bundleIdOf(fields["id"], `${name}.id`),
    chainId: requireChainId(fields["chainId"], `${name}.chainId`),
    account: address("account"),
    atomic: true,
    callCount,
    callsHash: word("callsHash"),
    validUntil: requireValidUntil(fields["validUntil"], `${name}.validUntil`),
  } as const;
  const selector = fields["selector"];

  if (lane === "erc4337") {
    const paymasterSponsored = fields["paymasterSponsored"];
    if (selector !== SEL_EXEC4337 || typeof paymasterSponsored !== "boolean") {
      throw new CodecError(`${name} must have the user operation selector and a boolean paymasterSponsored`);
    }
    const bundle: GlauxEip5792UserOpBundle = {
      ...base,
      lane: "erc4337",
      selector: SEL_EXEC4337,
      entryPoint: address("entryPoint"),
      userOpHash: word("userOpHash"),
      paymasterSponsored,
      fromBlock: toUint(fields["fromBlock"], 256, `${name}.fromBlock`),
    };
    return Object.freeze(bundle);
  }

  if ((selector !== SEL_SPEND && selector !== SEL_UPDATE_SPEND) || fields["submitterPaysGas"] !== true) {
    throw new CodecError(`${name} must have a spend selector and submitterPaysGas true`);
  }
  const nonce = toUint(fields["nonce"], 40, `${name}.nonce`);
  const digest = word("digest");
  if (digest !== spendDigest(base.account, base.chainId, nonce, base.validUntil, base.callsHash)) {
    throw new CodecError(`${name}.digest is not the spend digest of the bundle`);
  }
  const bundle: GlauxEip5792NativeBundle = {
    ...base,
    lane: "native",
    selector: selector === SEL_SPEND ? SEL_SPEND : SEL_UPDATE_SPEND,
    txHash: word("txHash"),
    submitterAddress: address("submitterAddress"),
    submitterPaysGas: true,
    nonce,
    digest,
    ...(fields["fromBlock"] === undefined
      ? {}
      : { fromBlock: toUint(fields["fromBlock"], 256, `${name}.fromBlock`) }),
  };
  return Object.freeze(bundle);
}

/** `JSON.stringify` with integers as decimal text. */
function stringify(value: unknown): string {
  return JSON.stringify(value, (_key, item: unknown) => (typeof item === "bigint" ? item.toString() : item));
}

function encode(records: Records): string {
  const data = { schema: SCHEMA, bundles: [...records.values()].map(({ status, bundle }) => ({ status, bundle })) };
  const checksum = createHash("sha256").update(stringify(data)).digest("hex");
  return `${stringify({ ...data, checksum })}\n`;
}

function decodeBundle(value: unknown, name: string): GlauxEip5792Bundle {
  const fields: Record<string, unknown> = { ...requireRecord(value, name) };
  for (const field of INTEGER_FIELDS) {
    const text = fields[field];
    if (text === undefined) continue;
    if (typeof text !== "string" || !DECIMAL_PATTERN.test(text)) {
      throw new CodecError(`${name}.${field} must be a decimal integer`);
    }
    fields[field] = BigInt(text);
  }
  return canonicalBundle(fields, name);
}

function decode(raw: string): Records {
  try {
    const doc = requireRecord(JSON.parse(raw), "store");
    const bundles: unknown = doc["bundles"];
    if (doc["schema"] !== SCHEMA || !Array.isArray(bundles)) throw new CodecError("Invalid schema");
    const records: Records = new Map();
    for (const [index, item] of (bundles as readonly unknown[]).entries()) {
      const name = `store.bundles[${index}]`;
      const entry = requireRecord(item, name);
      const bundle = decodeBundle(entry["bundle"], `${name}.bundle`);
      if (records.has(bundle.id)) throw new CodecError(`${name} repeats the id of another bundle`);
      records.set(bundle.id, Object.freeze({ bundle, status: requireStatus(entry["status"], `${name}.status`) }));
    }
    // Canonical bytes also reject duplicate JSON keys, extra fields, truncation and bit flips.
    if (encode(records) !== raw) throw new CodecError("Invalid encoding or checksum");
    return records;
  } catch (cause) {
    throw new GlauxError("Invalid EIP-5792 bundle store file", { cause });
  }
}

/** Options of `FileEip5792Store`. */
export interface FileEip5792StoreOptions {
  /** Refuse a missing file from the first operation on. Set it when reopening a store after a restart. */
  readonly requireExisting?: boolean;
}

/**
 * An `Eip5792BundleStore` in one JSON file, for a private directory on a local filesystem with atomic rename and
 * directory fsync. Give it to `GlauxEip5792Adapter` as `bundleStore` to keep answering `wallet_getCallsStatus` for
 * batches submitted before a restart.
 *
 * Every write replaces the whole file through a synced temporary file with mode `0600`, under an exclusive
 * `<path>.lock`. A lock left by a crash is never taken over: stop every writer, then remove it. A file that is
 * corrupt or was altered is refused with `GlauxError` and left as it is. By default the first `save` creates the
 * file; once an instance has seen or created it, a file that disappears is an error and not an empty store.
 */
export class FileEip5792Store implements Eip5792BundleStore {
  readonly #path: string;
  #requireExisting: boolean;

  constructor(path: string, options: FileEip5792StoreOptions = {}) {
    if (typeof path !== "string" || path.length === 0) {
      throw new CodecError("path must be a non-empty string");
    }
    this.#path = resolve(path);
    const { requireExisting } = readPlainObject(options, ["requireExisting"], "options", "the file store options");
    if (requireExisting !== undefined && typeof requireExisting !== "boolean") {
      throw new CodecError("options.requireExisting must be a boolean");
    }
    this.#requireExisting = requireExisting ?? false;
  }

  save(bundle: GlauxEip5792Bundle): void {
    const canonical = canonicalBundle(bundle, "bundle");
    this.#change((records) => {
      const known = records.get(canonical.id);
      if (known !== undefined) {
        if (stringify(known.bundle) !== stringify(canonical)) {
          throw new Eip5792Error(`another batch already has the id ${canonical.id}`);
        }
        return false;
      }
      records.set(canonical.id, { bundle: canonical, status: EIP5792_STATUS_PENDING });
      return true;
    });
  }

  get(id: string): Eip5792BundleRecord | undefined {
    const key = bundleIdOf(id, "id");
    return this.#load().get(key);
  }

  updateStatus(id: string, status: Eip5792Status): void {
    const key = bundleIdOf(id, "id");
    const next = requireStatus(status, "status");
    this.#change((records) => {
      const known = records.get(key);
      if (known === undefined) {
        throw new Eip5792Error(`no batch has the id ${key}`);
      }
      records.set(key, { bundle: known.bundle, status: next });
      return known.status !== next;
    });
  }

  list(): readonly Eip5792BundleRecord[] {
    return [...this.#load().values()];
  }

  delete(id: string): boolean {
    const key = bundleIdOf(id, "id");
    return this.#change((records) => records.delete(key));
  }

  #load(): Records {
    let fd: number | undefined;
    let raw: string;
    try {
      fd = openSync(this.#path, constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK);
      this.#requireExisting = true;
      const stat = fstatSync(fd, { bigint: true });
      if (!stat.isFile() || stat.nlink !== 1n) {
        throw new GlauxError("The bundle store must be a regular file with a single link");
      }
      const current = lstatSync(this.#path, { bigint: true });
      if (current.dev !== stat.dev || current.ino !== stat.ino) {
        throw new GlauxError("The bundle store path changed while opening the file");
      }
      raw = readFileSync(fd, "utf8");
    } catch (cause) {
      if (!(cause instanceof Error && "code" in cause)) throw cause;
      if (cause.code === "ELOOP") {
        this.#requireExisting = true;
        throw new GlauxError("The bundle store cannot be a symbolic link", { cause });
      }
      if (cause.code !== "ENOENT") throw cause;
      if (this.#requireExisting) throw new GlauxError("EIP-5792 bundle store file not found", { cause });
      return new Map();
    } finally {
      if (fd !== undefined) closeSync(fd);
    }
    return decode(raw);
  }

  /** Run one change under the lock and write the file when it answers true. It returns that answer. */
  #change(apply: (records: Records) => boolean): boolean {
    const lock = `${this.#path}.lock`;
    let fd: number;
    try {
      fd = openSync(lock, "wx", 0o600);
    } catch (cause) {
      throw new GlauxError(
        `Cannot acquire bundle store lock ${lock}. Check for an active writer or a stale lock.`,
        { cause },
      );
    }
    let completed = false;
    try {
      try {
        writeFileSync(fd, `${pid}\n`);
      } finally {
        closeSync(fd);
      }
      const records = this.#load();
      const changed = apply(records);
      if (changed) {
        replace(this.#path, encode(records));
        this.#requireExisting = true;
      }
      // An earlier rename can be visible even if its directory sync failed. An identical retry syncs it again.
      syncDirectory(this.#path);
      completed = true;
      return changed;
    } finally {
      try {
        unlinkSync(lock);
      } catch (cause) {
        // Preserve the original failure if cleanup also fails.
        if (completed) throw cause;
      }
    }
  }
}
