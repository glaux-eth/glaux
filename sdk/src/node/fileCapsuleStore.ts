// SPDX-License-Identifier: MIT

import { createHash, randomUUID } from "node:crypto";
import {
  closeSync, constants, fchmodSync, fstatSync, fsyncSync, lstatSync, openSync, readFileSync, renameSync, unlinkSync,
  writeFileSync,
} from "node:fs";
import { resolve } from "node:path";
import { pid } from "node:process";

import { type Address, type Hex32, ADDRESS_LENGTH, WORD_LENGTH, assertHex, toUint } from "../bytes.js";
import type { StateWord } from "../commitment.js";
import { CodecError, EquivocationError, GlauxError, StaleCapsuleError } from "../errors.js";
import {
  type CapsuleLineageStore,
  type LiveStateAnchor,
  type StoredCapsuleHead,
  MAX_CAPSULE_LINEAGE_STEPS,
} from "../recovery/capsule.js";
import { JsonScanner, deepFreeze } from "../recovery/descriptor.js";
import { readPlainArray, readPlainObject } from "../strict.js";
import { type Fields, requireChainId } from "../support.js";
import { syncDirectory } from "./fileJournal.js";

const SCHEMA = "glaux-capsule-store/v1";
const HEAD_KEYS = [
  "account", "genesisCommitment", "lineageDigests", "headUpdateNonce", "headPqEpoch", "headCommitment", "headPqRoot",
  "lastAnchor",
];
const ANCHOR_KEYS = [
  "chainId", "blockNumber", "blockHash", "timestamp", "cloneVerified", "stateWord", "pqRoot", "moduleEpoch",
  "moduleAddress", "moduleCodeHash", "l1BlockHash",
];
const STATE_WORD_KEYS = [
  "nonce", "updateNonce", "modePq", "lock", "rotated", "upgraded", "anchored", "reserved", "commitmentHigh",
];

type Heads = Map<Address, StoredCapsuleHead>;

/** Strict readers of the fields of one record. Each error names the field. */
function readerOf(source: Fields, name: string) {
  const uint = (field: string, bits: number): bigint => toUint(source[field], bits, `${name}.${field}`);
  return {
    uint,
    small: (field: string, bits: number): number => Number(uint(field, bits)),
    word: (field: string): Hex32 => assertHex(source[field], `${name}.${field}`, WORD_LENGTH),
    address: (field: string): Address => assertHex(source[field], `${name}.${field}`, ADDRESS_LENGTH),
    flag: (field: string): boolean => {
      const value = source[field];
      if (typeof value !== "boolean") {
        throw new CodecError(`${name}.${field} must be a boolean`);
      }
      return value;
    },
  };
}

function canonicalStateWord(value: unknown, name: string): StateWord {
  const source = readPlainObject(value, STATE_WORD_KEYS, name, "a state word");
  const read = readerOf(source, name);
  return {
    nonce: read.uint("nonce", 40),
    updateNonce: read.small("updateNonce", 16),
    modePq: read.flag("modePq"),
    lock: read.flag("lock"),
    rotated: read.flag("rotated"),
    upgraded: read.flag("upgraded"),
    anchored: read.flag("anchored"),
    reserved: read.small("reserved", 3),
    commitmentHigh: read.uint("commitmentHigh", 192),
  };
}

function canonicalAnchor(value: unknown, name: string): LiveStateAnchor {
  const source = readPlainObject(value, ANCHOR_KEYS, name, "a live state anchor");
  const read = readerOf(source, name);
  return {
    chainId: requireChainId(source["chainId"], `${name}.chainId`),
    blockNumber: read.uint("blockNumber", 64),
    blockHash: read.word("blockHash"),
    timestamp: read.uint("timestamp", 256),
    cloneVerified: read.flag("cloneVerified"),
    stateWord: canonicalStateWord(source["stateWord"], `${name}.stateWord`),
    pqRoot: read.word("pqRoot"),
    ...(source["moduleEpoch"] === undefined ? {} : { moduleEpoch: read.small("moduleEpoch", 32) }),
    ...(source["moduleAddress"] === undefined ? {} : { moduleAddress: read.address("moduleAddress") }),
    ...(source["moduleCodeHash"] === undefined ? {} : { moduleCodeHash: read.word("moduleCodeHash") }),
    ...(source["l1BlockHash"] === undefined ? {} : { l1BlockHash: read.word("l1BlockHash") }),
  };
}

/** Check every field of a head and return a frozen copy with its fields in one fixed order. */
function canonicalHead(value: unknown, name: string): StoredCapsuleHead {
  const source = readPlainObject(value, HEAD_KEYS, name, "a stored capsule head");
  const read = readerOf(source, name);
  const digests = readPlainArray(source["lineageDigests"], `${name}.lineageDigests`, MAX_CAPSULE_LINEAGE_STEPS + 1);
  if (digests.length === 0) {
    throw new CodecError(`${name}.lineageDigests must contain a birth digest`);
  }
  return deepFreeze<StoredCapsuleHead>({
    account: read.address("account"),
    genesisCommitment: read.word("genesisCommitment"),
    lineageDigests: Array.from(digests, (digest: unknown, index) =>
      assertHex(digest, `${name}.lineageDigests[${index}]`, WORD_LENGTH)),
    headUpdateNonce: read.small("headUpdateNonce", 16),
    headPqEpoch: read.small("headPqEpoch", 32),
    headCommitment: read.word("headCommitment"),
    headPqRoot: read.word("headPqRoot"),
    ...(source["lastAnchor"] === undefined
      ? {}
      : { lastAnchor: canonicalAnchor(source["lastAnchor"], `${name}.lastAnchor`) }),
  });
}

/** JSON text with every integer written in digits, whatever its size: `JsonScanner` reads them back exactly. */
function stringify(value: unknown): string {
  if (typeof value === "bigint") {
    return value.toString(10);
  }
  if (Array.isArray(value)) {
    return `[${value.map((item: unknown) => stringify(item)).join(",")}]`;
  }
  if (typeof value === "object" && value !== null) {
    return `{${Object.entries(value).map(([key, item]) => `${JSON.stringify(key)}:${stringify(item)}`).join(",")}}`;
  }
  return JSON.stringify(value);
}

function encode(heads: Heads): string {
  const data = { schema: SCHEMA, heads: [...heads.values()] };
  const checksum = createHash("sha256").update(stringify(data)).digest("hex");
  return `${stringify({ ...data, checksum })}\n`;
}

function decode(raw: string): Heads {
  try {
    const doc = readPlainObject(new JsonScanner(raw).document(), ["schema", "heads", "checksum"], "store", "a capsule store");
    const list: unknown = doc["heads"];
    if (doc["schema"] !== SCHEMA || !Array.isArray(list)) throw new CodecError("Invalid schema");
    const heads: Heads = new Map();
    for (const [index, item] of (list as readonly unknown[]).entries()) {
      const head = canonicalHead(item, `store.heads[${index}]`);
      if (heads.has(head.account)) throw new CodecError(`store.heads[${index}] repeats an account`);
      heads.set(head.account, head);
    }
    // Canonical bytes also reject extra fields, truncation and bit flips.
    if (encode(heads) !== raw) throw new CodecError("Invalid encoding or checksum");
    return heads;
  } catch (cause) {
    throw new GlauxError("Invalid capsule store file", { cause });
  }
}

function replace(path: string, data: string): void {
  const temp = `${path}.${randomUUID()}.tmp`;
  const fd = openSync(temp, "wx", 0o600);
  try {
    try {
      fchmodSync(fd, 0o600);
      writeFileSync(fd, data);
      fsyncSync(fd);
    } finally {
      closeSync(fd);
    }
    renameSync(temp, path);
  } catch (cause) {
    try {
      unlinkSync(temp);
    } catch {
      // Preserve the original failure.
    }
    throw cause;
  }
}

/** Refuse a head that leaves the stored history or fails to extend it. */
function requireExtension(stored: StoredCapsuleHead, next: StoredCapsuleHead): void {
  const shared = Math.min(stored.lineageDigests.length, next.lineageDigests.length);
  for (let index = 0; index < shared; index++) {
    if (stored.lineageDigests[index] !== next.lineageDigests[index]) {
      throw new EquivocationError(`the head leaves the stored history at lineage entry ${index}`);
    }
  }
  if (next.lineageDigests.length <= stored.lineageDigests.length) {
    throw new StaleCapsuleError("the head does not extend the stored history");
  }
}

/** Options of `FileCapsuleStore`. */
export interface FileCapsuleStoreOptions {
  /** Refuse a missing file from the first operation on. Set it when reopening a store after a restart. */
  readonly requireExisting?: boolean;
}

/**
 * A `CapsuleLineageStore` in one JSON file, for a private directory on a local filesystem with atomic rename and
 * directory fsync. Give it to `RecoveryCapsuleGuard` to keep refusing older capsules after a restart.
 *
 * Every write replaces the whole file through a synced temporary file with mode `0600`, under an exclusive
 * `<path>.lock`. The stored history is compared again under that lock, so two processes that accept two branches at
 * once cannot both store theirs, and a concurrent replay cannot replace the accepted anchor. Both operations are
 * synchronous. A lock left by a crash remains until an operator stops every writer and removes it.
 *
 * A file that is corrupt or was altered is refused with `GlauxError` and left as it is. By default the first `put`
 * creates the file; once an instance has seen or created it, a file that disappears is an error and not an empty
 * store. The checksum detects damage and not an attacker who can write the file.
 */
export class FileCapsuleStore implements CapsuleLineageStore {
  readonly #path: string;
  #requireExisting: boolean;

  constructor(path: string, options: FileCapsuleStoreOptions = {}) {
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

  get(account: Address): StoredCapsuleHead | undefined {
    const key = assertHex(account, "account", ADDRESS_LENGTH);
    return this.#load(true).get(key);
  }

  put(head: StoredCapsuleHead): void {
    const next = canonicalHead(head, "head");
    const lock = `${this.#path}.lock`;
    let fd: number;
    try {
      fd = openSync(lock, "wx", 0o600);
    } catch (cause) {
      throw new GlauxError(
        `Cannot acquire capsule store lock ${lock}. Check for an active writer or a stale lock.`,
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
      const heads = this.#load();
      const stored = heads.get(next.account);
      if (stored !== undefined) {
        requireExtension(stored, next);
      }
      heads.set(next.account, next);
      replace(this.#path, encode(heads));
      this.#requireExisting = true;
      syncDirectory(this.#path);
      completed = true;
    } finally {
      try {
        unlinkSync(lock);
      } catch (cause) {
        // Preserve the original failure if cleanup also fails.
        if (completed) throw cause;
      }
    }
    // Persist the lock removal after the head's rename is durable.
    syncDirectory(this.#path);
  }

  #load(retryReplacement = false): Heads {
    let fd: number;
    try {
      fd = openSync(this.#path, constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK);
    } catch (cause) {
      if (!(cause instanceof Error && "code" in cause)) throw cause;
      if (cause.code === "ELOOP") {
        this.#requireExisting = true;
        throw new GlauxError("The capsule store cannot be a symbolic link", { cause });
      }
      if (cause.code !== "ENOENT") throw cause;
      if (this.#requireExisting) throw new GlauxError("capsule store file not found", { cause });
      return new Map();
    }
    this.#requireExisting = true;
    try {
      const stat = fstatSync(fd, { bigint: true });
      const current = lstatSync(this.#path, { bigint: true, throwIfNoEntry: false });
      if (!stat.isFile() || stat.nlink > 1n || (current !== undefined && (!current.isFile() || current.nlink !== 1n))) {
        throw new GlauxError("The capsule store must be a regular file with a single link");
      }
      const sameFile = current?.dev === stat.dev && current.ino === stat.ino;
      if (sameFile && stat.nlink === 1n) {
        return decode(readFileSync(fd, "utf8"));
      }
      // A concurrent rename can replace the inode between open and validation. Retry only an unlocked read.
      if (!retryReplacement || current === undefined || sameFile) {
        throw new GlauxError("The capsule store path changed while opening the file");
      }
    } finally {
      closeSync(fd);
    }
    return this.#load();
  }
}
