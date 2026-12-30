// SPDX-License-Identifier: MIT

import { createHash, randomUUID } from "node:crypto";
import {
  closeSync, constants, fchmodSync, fstatSync, fsyncSync, lstatSync, openSync, readFileSync, renameSync, unlinkSync,
  writeFileSync,
} from "node:fs";
import { dirname, resolve } from "node:path";
import { pid } from "node:process";

import { keccak_256 } from "@noble/hashes/sha3";
import {
  type BytesLike, type Hex32, type UintLike, bytesToHex, concatBytes, hexToBytes, toHex, toUint, uintToBytes, utf8ToBytes,
} from "../bytes.js";
import { OP_ADD, OP_INIT_RESERVE, OP_REMOVE, OP_REPLACE, OP_SET_MODULE } from "../constants.js";
import { configDigest } from "../digests.js";
import { CodecError, EquivocationError, GlauxError } from "../errors.js";
import {
  InMemoryJournalStore, canonicalRecord,
  type JournalEntryRecord, type JournalReservationResult, type JournalStore,
} from "../journal.js";
import { JsonScanner } from "../recovery/descriptor.js";
import { readPlainObject } from "../strict.js";
import { requireKnownFields, requireRecord } from "../support.js";

const SCHEMA = "glaux-file-journal/v1";
const JOURNAL_READ_FLAGS = constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK;
const RECOVERY_OPS = new Map([
  ["ADD", OP_ADD], ["REPLACE", OP_REPLACE], ["REMOVE", OP_REMOVE],
  ["SET_MODULE", OP_SET_MODULE], ["INIT_RESERVE", OP_INIT_RESERVE],
]);
const IDENTITY_DOMAIN = utf8ToBytes("glaux-recovery-sign-journal/update-identity/v1");

export interface RecoveryUpdateIntent {
  readonly account: BytesLike;
  readonly updateNonce: UintLike;
  readonly configDigest: BytesLike;
  /** Supply this to also bind the base commitment, PQ root and old salt. */
  readonly updateIdentity?: BytesLike;
}

function recoveryEntry(value: unknown) {
  const entry = requireRecord(value, "entry");
  requireKnownFields(entry, [
    "account", "update_nonce", "op", "index", "subject", "new_salt", "base_commitment",
    "pq_root", "old_salt", "config_digest", "update_identity",
  ], "entry", "a recovery journal entry");
  const account = hexToBytes(entry.account, "account", 20);
  const nonce = toUint(entry.update_nonce, 16, "update_nonce");
  const op = typeof entry.op === "string" ? RECOVERY_OPS.get(entry.op) : undefined;
  if (!nonce || op === undefined) throw new CodecError("Invalid recovery journal operation or nonce");
  const index = toUint(entry.index, 8, "index");
  const word = (field: string) => hexToBytes(entry[field], field, 32);
  const subject = word("subject");
  const salt = word("new_salt");
  const digest = configDigest(account, nonce, op, index, subject, salt);
  const identity = bytesToHex(keccak_256(concatBytes(
    IDENTITY_DOMAIN, account, uintToBytes(nonce, 32), Uint8Array.of(op, Number(index)), subject, salt,
    word("base_commitment"), word("pq_root"), word("old_salt"), word("config_digest"),
  )));
  if (digest !== bytesToHex(word("config_digest")) || identity !== bytesToHex(word("update_identity"))) {
    throw new CodecError("Recovery journal digest or identity does not match the recorded update");
  }
  return { key: `${bytesToHex(account)}:${nonce}`, digest, identity };
}

function readJournalFile(fd: number, path: string): string {
  const stat = fstatSync(fd, { bigint: true });
  if (!stat.isFile() || stat.nlink !== 1n) throw new GlauxError("Journal must be a regular file with a single link");
  const current = lstatSync(path, { bigint: true });
  if (current.dev !== stat.dev || current.ino !== stat.ino) {
    throw new GlauxError("Journal path changed while opening the file");
  }
  return readFileSync(fd, "utf8");
}

/** Read-only snapshot check. Serialize writers across tools and reserve in the SDK journal before signing. */
export function assertNoRecoveryJournalConflict(recoveryJournalPath: string, intent: RecoveryUpdateIntent): void {
  const account = toHex(intent.account, "account", 20);
  const nonce = toUint(intent.updateNonce, 16, "updateNonce");
  if (!nonce) throw new CodecError("updateNonce must be positive");
  const digest = toHex(intent.configDigest, "configDigest", 32);
  const identity = intent.updateIdentity === undefined ? undefined : toHex(intent.updateIdentity, "updateIdentity", 32);
  const fd = openSync(recoveryJournalPath, JOURNAL_READ_FLAGS);
  let raw: string;
  try {
    raw = readJournalFile(fd, recoveryJournalPath);
  } finally {
    closeSync(fd);
  }
  const doc = requireRecord(new JsonScanner(raw).document(), "journal");
  requireKnownFields(doc, ["schema", "entries"], "journal", "a recovery journal");
  if (doc.schema !== "glaux-recovery-sign-journal/v1" || !Array.isArray(doc.entries)) {
    throw new CodecError("Invalid recovery sign journal");
  }
  const seen = new Set<string>();
  for (const raw of doc.entries) {
    const entry = recoveryEntry(raw);
    if (seen.has(entry.key)) throw new CodecError("Duplicate recovery journal position");
    seen.add(entry.key);
    if (entry.key === `${account}:${nonce}` &&
        (entry.digest !== digest || (identity !== undefined && entry.identity !== identity))) {
      throw new EquivocationError(`Recovery journal holds a different update for ${entry.key}`);
    }
  }
}

/** Replay the successful writes, including renewals, through the same rules as a live reservation. */
class Snapshot {
  readonly store = new InMemoryJournalStore();
  readonly entries: JournalEntryRecord[] = [];
  readonly latestUpgrades = new Map<string, { n: bigint; validUntil: bigint; payloadHash: Hex32 }>();

  reserve(input: unknown): JournalReservationResult {
    const { record } = canonicalRecord(input);
    const result = this.store.reserveOrVerify(record);
    if (result.status === "reserved") {
      this.entries.push(record);
      if (record.kind === "upgrade") {
        this.latestUpgrades.set(String(record.account), {
          n: BigInt(record.n), validUntil: BigInt(record.validUntil), payloadHash: result.payloadHash,
        });
      }
    }
    return result;
  }

  encode(): string {
    const data = {
      schema: SCHEMA, entries: this.entries, latestUpgrades: Object.fromEntries(this.latestUpgrades),
    };
    // All journal counters and expiries are at most uint40, so JSON numbers are exact.
    const json = (_key: string, value: unknown) => typeof value === "bigint" ? Number(value) : value;
    const checksum = createHash("sha256").update(JSON.stringify(data, json)).digest("hex");
    return JSON.stringify({ ...data, checksum }, json) + "\n";
  }
}

function decode(raw: string): Snapshot {
  const snapshot = new Snapshot();
  try {
    const doc = requireRecord(JSON.parse(raw), "journal");
    if (doc.schema !== SCHEMA || !Array.isArray(doc.entries)) throw new Error("Invalid schema");
    for (const entry of doc.entries) {
      if (snapshot.reserve(entry).status !== "reserved") throw new Error("Duplicate reservation");
    }
    // Canonical bytes also reject duplicate JSON keys, extra fields, stale checkpoints and bit flips.
    if (snapshot.encode() !== raw) throw new Error("Invalid journal encoding, checkpoints or checksum");
    return snapshot;
  } catch (cause) {
    throw new GlauxError("Invalid journal file, refusing to sign", { cause });
  }
}

/** Write a private file through a synced temporary file and a rename. Not part of the public interface. */
export function replace(path: string, data: string): void {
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
      // Preserve the original write, sync or rename failure.
    }
    throw cause;
  }
}

/** Make a rename in the directory of `path` durable. Not part of the public interface. */
export function syncDirectory(path: string): void {
  const fd = openSync(dirname(path), "r");
  try {
    fsyncSync(fd);
  } finally {
    closeSync(fd);
  }
}

/**
 * Synchronous Node reference store for a private directory on a local filesystem with atomic rename
 * and directory fsync. Every signer must use the same path. A stale lock requires offline recovery.
 * By default the first reservation can create a journal. Pass `{ requireExisting: true }` when
 * reopening one after a restart. Once this instance sees or creates a file, every operation requires it.
 */
export class FileJournalStore implements JournalStore {
  readonly #path: string;
  #requireExisting: boolean;

  constructor(path: string, options: { readonly requireExisting?: boolean } = {}) {
    this.#path = resolve(path);
    const { requireExisting } = readPlainObject(options, ["requireExisting"], "options", "file journal options");
    if (requireExisting !== undefined && typeof requireExisting !== "boolean") {
      throw new CodecError("options.requireExisting must be a boolean");
    }
    this.#requireExisting = requireExisting ?? false;
  }

  #load(): Snapshot {
    let fd: number | undefined;
    let raw: string;
    try {
      fd = openSync(this.#path, JOURNAL_READ_FLAGS);
      this.#requireExisting = true;
      raw = readJournalFile(fd, this.#path);
    } catch (cause) {
      if (!(cause instanceof Error && "code" in cause)) throw cause;
      if (cause.code === "ELOOP") {
        this.#requireExisting = true;
        throw new GlauxError("Journal cannot be a symbolic link", { cause });
      }
      if (cause.code !== "ENOENT") throw cause;
      if (this.#requireExisting) throw new GlauxError("journal not found, refusing to sign", { cause });
      return new Snapshot();
    } finally {
      if (fd !== undefined) closeSync(fd);
    }
    return decode(raw);
  }

  reserveOrVerify(record: JournalEntryRecord): JournalReservationResult {
    const lock = this.#path + ".lock";
    let fd: number;
    try {
      fd = openSync(lock, "wx", 0o600);
    } catch (cause) {
      // Never steal a possibly live writer's lock based on age or PID reuse.
      throw new GlauxError(`Cannot acquire journal lock ${lock}. Check for an active writer or a stale lock.`, { cause });
    }
    let completed = false;
    try {
      try {
        writeFileSync(fd, String(pid) + "\n");
      } finally {
        closeSync(fd);
      }
      const snapshot = this.#load();
      const result = snapshot.reserve(record);
      if (result.status === "reserved") {
        replace(this.#path, snapshot.encode());
        this.#requireExisting = true;
      }
      // An earlier rename can be visible even if its directory sync failed. Retry that sync on identical calls.
      syncDirectory(this.#path);
      completed = true;
      return result;
    } finally {
      try {
        unlinkSync(lock);
      } catch (cause) {
        // Preserve the reservation failure if cleanup also fails.
        if (completed) throw cause;
      }
    }
  }

  get(key: string): Hex32 | undefined {
    return this.#load().store.get(key);
  }

  highestUpgradeEpoch(account: BytesLike): bigint | undefined {
    return this.#load().store.highestUpgradeEpoch(account);
  }
}
