// SPDX-License-Identifier: MIT

import { createHash, randomUUID } from "node:crypto";
import {
  closeSync, fsyncSync, lstatSync, openSync, readFileSync, renameSync, unlinkSync, writeFileSync,
} from "node:fs";
import { dirname, resolve } from "node:path";
import { pid } from "node:process";

import type { BytesLike, Hex32 } from "../bytes.js";
import { GlauxError } from "../errors.js";
import {
  InMemoryJournalStore, canonicalRecord,
  type JournalEntryRecord, type JournalReservationResult, type JournalStore,
} from "../journal.js";
import { requireRecord } from "../support.js";

const SCHEMA = "glaux-file-journal/v1";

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

function load(path: string): Snapshot {
  const snapshot = new Snapshot();
  const stat = lstatSync(path, { throwIfNoEntry: false });
  if (!stat) return snapshot;
  if (!stat.isFile() || stat.nlink !== 1) throw new GlauxError("Journal must be a regular file with a single link");
  const raw = readFileSync(path, "utf8");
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

function replace(path: string, data: string): void {
  const temp = `${path}.${randomUUID()}.tmp`;
  const fd = openSync(temp, "wx", 0o600);
  try {
    try {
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

function syncDirectory(path: string): void {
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
 */
export class FileJournalStore implements JournalStore {
  readonly #path: string;

  constructor(path: string) {
    this.#path = resolve(path);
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
      const snapshot = load(this.#path);
      const result = snapshot.reserve(record);
      if (result.status === "reserved") replace(this.#path, snapshot.encode());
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
    return load(this.#path).store.get(key);
  }

  highestUpgradeEpoch(account: BytesLike): bigint | undefined {
    return load(this.#path).store.highestUpgradeEpoch(account);
  }
}
