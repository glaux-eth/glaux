// SPDX-License-Identifier: MIT

import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import fs, {
  closeSync, existsSync, mkdtempSync, openSync, readFileSync, readdirSync, rmSync, statSync, unlinkSync, writeFileSync,
} from "node:fs";
import { syncBuiltinESMExports } from "node:module";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test, type TestContext } from "node:test";

import { CodecError, EquivocationError, guardBeforeSign, type Hex, type JournalEntryRecord } from "../src/index.js";
import { FileJournalStore } from "../src/node/fileJournal.js";

const account = `0x${"11".repeat(20)}` as Hex;
const target = `0x${"22".repeat(20)}` as Hex;
const payloadHash = `0x${"33".repeat(32)}` as Hex;
const pqRoot = `0x${"44".repeat(32)}` as Hex;
const update = { kind: "update", account, updateNonce: 1, payloadHash } as const;
const upgrade = { kind: "upgrade", account, target, codeHash: payloadHash, pqRoot,
  n: 1, currentEpoch: 0, validUntil: 100 } as const;

function journalPath(t: TestContext): string {
  const dir = mkdtempSync(join(tmpdir(), "glaux-journal-"));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  return join(dir, "journal.json");
}

test("Node package exports preserve a reservation across process exit before signing completes", t => {
  const path = journalPath(t);
  const writer = spawnSync(process.execPath, ["--input-type=module", "-e", `
    import { guardBeforeSign } from "@glaux-eth/sdk";
    import { FileJournalStore } from "@glaux-eth/sdk/node";
    await guardBeforeSign(new FileJournalStore(process.argv[1]), ${JSON.stringify(update)}, () => process.exit(42));
  `, path], { encoding: "utf8" });
  assert.equal(writer.status, 42, writer.stderr);
  const reader = spawnSync(process.execPath, ["--input-type=commonjs", "-e", `
    const { FileJournalStore } = require("@glaux-eth/sdk/node");
    console.log(new FileJournalStore(process.argv[1]).reserveOrVerify(${JSON.stringify(update)}).status);
  `, path], { encoding: "utf8" });
  assert.equal(reader.status, 0, reader.stderr);
  assert.equal(reader.stdout.trim(), "existing");
  assert.throws(() => new FileJournalStore(path).reserveOrVerify({ ...update, payloadHash: pqRoot }), EquivocationError);
});

test("independent instances reload all position kinds and refuse conflicting signatures without rewriting", async t => {
  const path = journalPath(t);
  const observer = new FileJournalStore(path);
  const records = [
    update, { kind: "pqCert", account, oldPqRoot: pqRoot, payloadHash },
    { kind: "migra", account, pqRoot, payloadHash },
    { kind: "pqSetModule", account, pqRoot, moduleEpoch: 1n, payloadHash },
  ] as const;
  const reservations = records.map(record => new FileJournalStore(path).reserveOrVerify(record));
  const before = statSync(path);
  const bytes = readFileSync(path);
  for (const [i, record] of records.entries()) {
    const reservation = reservations[i]!;
    assert.equal(reservation.status, "reserved");
    assert.equal(observer.get(reservation.key), payloadHash);
    assert.deepEqual(observer.reserveOrVerify(record), { ...reservation, status: "existing" });
    await assert.rejects(guardBeforeSign(observer, { ...record, payloadHash: pqRoot }, () => assert.fail()), EquivocationError);
  }
  assert.equal(statSync(path).ino, before.ino);
  assert.deepEqual(readFileSync(path), bytes);
});

test("atomic replacement preserves the previous open snapshot and cleans up the lock", t => {
  const path = journalPath(t);
  const store = new FileJournalStore(path);
  assert.equal(store.get("unused"), undefined);
  store.reserveOrVerify(update);
  const before = readFileSync(path);
  const fd = openSync(path, "r");
  try {
    store.reserveOrVerify({ ...update, updateNonce: 2 });
    assert.deepEqual(readFileSync(fd), before);
    assert.notDeepEqual(readFileSync(path), before);
  } finally {
    closeSync(fd);
  }
  assert.deepEqual(readdirSync(join(path, "..")), ["journal.json"]);
});

test("temporary file cleanup cannot mask the original rename failure", t => {
  const path = journalPath(t);
  const failure = new Error("rename failed");
  const unlinkSyncOriginal = fs.unlinkSync;
  const rename = t.mock.method(fs, "renameSync", () => { throw failure; });
  const unlink = t.mock.method(fs, "unlinkSync", (file: string) => {
    if (file.endsWith(".tmp")) throw new Error("cleanup failed");
    unlinkSyncOriginal(file);
  });
  syncBuiltinESMExports();
  try {
    assert.throws(() => new FileJournalStore(path).reserveOrVerify(update), error => error === failure);
    assert.equal(unlink.mock.callCount(), 2);
    assert.ok(!existsSync(path + ".lock"));
  } finally {
    rename.mock.restore();
    unlink.mock.restore();
    syncBuiltinESMExports();
  }
});

test("lock cleanup cannot mask the original reservation failure", t => {
  const path = journalPath(t);
  const lock = path + ".lock";
  const failure = new Error("rename failed");
  const unlinkSyncOriginal = fs.unlinkSync;
  const rename = t.mock.method(fs, "renameSync", () => { throw failure; });
  const unlink = t.mock.method(fs, "unlinkSync", (file: string) => {
    if (file === lock) throw new Error("lock cleanup failed");
    unlinkSyncOriginal(file);
  });
  syncBuiltinESMExports();
  try {
    assert.throws(() => new FileJournalStore(path).reserveOrVerify(update), error => error === failure);
    assert.deepEqual(unlink.mock.calls.map(call => call.arguments[0]).slice(1), [lock]);
    assert.equal(existsSync(path), false);
  } finally {
    rename.mock.restore();
    unlink.mock.restore();
    syncBuiltinESMExports();
  }
});

test("lock cleanup failure is surfaced after a successful reservation", t => {
  const path = journalPath(t);
  const lock = path + ".lock";
  const store = new FileJournalStore(path);
  const failure = new Error("lock cleanup failed");
  const unlinkSyncOriginal = fs.unlinkSync;
  const unlink = t.mock.method(fs, "unlinkSync", (file: string) => {
    if (file === lock) throw failure;
    unlinkSyncOriginal(file);
  });
  syncBuiltinESMExports();
  try {
    assert.throws(() => store.reserveOrVerify(update), error => error === failure);
    assert.deepEqual(unlink.mock.calls.map(call => call.arguments[0]), [lock]);
  } finally {
    unlink.mock.restore();
    syncBuiltinESMExports();
  }
  unlinkSync(lock);
  assert.equal(store.reserveOrVerify(update).status, "existing");
});

test("sync failures before and after rename block signing and leave a retryable snapshot", async t => {
  const path = journalPath(t);
  const store = new FileJournalStore(path);
  store.reserveOrVerify(update);
  const before = readFileSync(path);
  const realSync = fs.fsyncSync;
  let failDirectory = false;
  const sync = t.mock.method(fs, "fsyncSync", (fd: number) => {
    if (fs.fstatSync(fd).isDirectory() === failDirectory) throw new Error("sync failed");
    realSync(fd);
  });
  syncBuiltinESMExports();
  let signed = false;
  const attempt = () => guardBeforeSign(store, upgrade, () => { signed = true; });
  try {
    await assert.rejects(attempt(), /journal store failed/);
    assert.deepEqual(readFileSync(path), before);
    assert.deepEqual(readdirSync(join(path, "..")), ["journal.json"]);
    failDirectory = true;
    await assert.rejects(attempt(), /journal store failed/);
    assert.equal(new FileJournalStore(path).highestUpgradeEpoch(account), 1n);
    // The replacement is visible, but an identical retry still owes a directory sync.
    await assert.rejects(attempt(), /journal store failed/);
    assert.equal(signed, false);
  } finally {
    sync.mock.restore();
    syncBuiltinESMExports();
  }
  await attempt();
  assert.equal(signed, true);
});

test("a live or abandoned lock blocks signing until released by its owner or recovered offline", async t => {
  const path = journalPath(t);
  const store = new FileJournalStore(path);
  for (const owner of [String(process.pid), "2147483647", ""]) {
    writeFileSync(path + ".lock", owner);
    await assert.rejects(guardBeforeSign(store, update, () => assert.fail()), /lock/i);
    assert.equal(readFileSync(path + ".lock", "utf8"), owner);
    assert.ok(!existsSync(path));
    unlinkSync(path + ".lock");
  }
  assert.throws(() => store.reserveOrVerify({ ...update, updateNonce: 0 }), CodecError);
  assert.equal(store.reserveOrVerify(update).status, "reserved");
  assert.ok(!existsSync(path + ".lock"));
});

test("upgrade allocation, checkpoint replies and highest-only renewal survive reloads", async t => {
  const path = journalPath(t);
  const store = () => new FileJournalStore(path);
  const reserve = (record: JournalEntryRecord) => store().reserveOrVerify(record);
  assert.equal(store().highestUpgradeEpoch(account), undefined);
  assert.throws(() => reserve({ ...upgrade, n: 2 }), EquivocationError);
  const first = reserve(upgrade);
  assert.equal(first.previousUpgrade, null);
  const second = reserve({ ...upgrade, n: 2, validUntil: 2 ** 39 });
  assert.deepEqual(second.previousUpgrade, { n: 1n, validUntil: 100n, payloadHash: first.payloadHash });
  assert.equal(store().highestUpgradeEpoch(account), 2n);
  assert.equal(store().highestUpgradeEpoch(target), undefined);
  assert.deepEqual(reserve(upgrade), {
    key: first.key, payloadHash: first.payloadHash, status: "existing", highestUpgradeEpoch: 2n,
  });
  const renewal = { ...upgrade, n: 2, validUntil: 2 ** 39 + 1 };
  const before = readFileSync(path);
  for (const bad of [
    { ...upgrade, validUntil: 101 }, { ...renewal, n: 4 }, { ...renewal, validUntil: 99 },
    { ...renewal, target: account }, { ...renewal, codeHash: pqRoot }, { ...renewal, pqRoot: payloadHash },
  ]) assert.throws(() => reserve(bad), EquivocationError);
  assert.deepEqual(readFileSync(path), before);
  const renewed = reserve(renewal);
  assert.deepEqual(renewed.previousUpgrade, { n: 2n, validUntil: 2n ** 39n, payloadHash: second.payloadHash });
  assert.equal(store().get(second.key), renewed.payloadHash);
  assert.equal(reserve(renewal).status, "existing");
  await assert.rejects(guardBeforeSign(store(), { ...upgrade, n: 8, currentEpoch: 7 }, () => {
    throw new Error("signer failed");
  }), /signer failed/);
  assert.equal(store().highestUpgradeEpoch(account), 8n);
  assert.equal(reserve({ ...upgrade, n: 9 }).highestUpgradeEpoch, 9n);
});

test("malformed, duplicated or silently altered journal data fails closed on reads and writes", async t => {
  const path = journalPath(t);
  const store = new FileJournalStore(path);
  store.reserveOrVerify(update);
  store.reserveOrVerify(upgrade);
  const raw = readFileSync(path, "utf8");
  assert.ok(raw.startsWith("{"));
  const parsed = JSON.parse(raw);
  for (const broken of [
    "", "{", "null", "{}", '{"schema":null,' + raw.slice(1),
    raw.replace(payloadHash, pqRoot), JSON.stringify({ ...parsed, extra: true }),
    JSON.stringify({ ...parsed, latestUpgrades: {} }),
    JSON.stringify({ ...parsed, entries: [...parsed.entries, parsed.entries[0]] }),
  ]) {
    writeFileSync(path, broken);
    assert.throws(() => store.get("unused"), /journal/i);
    assert.throws(() => store.highestUpgradeEpoch(account), /journal/i);
    await assert.rejects(guardBeforeSign(store, update, () => assert.fail()), /journal/i);
    assert.equal(readFileSync(path, "utf8"), broken);
    assert.ok(!existsSync(path + ".lock"));
  }
});
