// SPDX-License-Identifier: MIT

import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import {
  closeSync, existsSync, mkdtempSync, openSync, readFileSync, readdirSync, rmSync, statSync, symlinkSync, unlinkSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test, type TestContext } from "node:test";

import {
  type Eip1193Provider,
  type Eip5792Receipt,
  type GlauxEip5792NativeBundle,
  type GlauxEip5792UserOpBundle,
  type Hex,
  type WalletGetCallsStatusResult,
  ABI_STATE,
  ANCHORED,
  CodecError,
  EIP5792_STATUS_CONFIRMED,
  EIP5792_STATUS_OFFCHAIN_FAILURE,
  EIP5792_STATUS_PENDING,
  EIP5792_VERSION,
  ENTRYPOINT,
  Eip5792Error,
  Eip5792RpcError,
  GlauxEip5792Adapter,
  GlauxError,
  SEL_EXEC4337,
  SEL_SPEND,
  TESTNET_CANDIDATE_K1_MANIFEST,
  TOPIC_USER_OPERATION_EVENT,
  ZERO_WORD,
  bytesToHex,
  cloneRuntime,
  concatBytes,
  encodeEip5792BundleId,
  loadDeploymentManifest,
  spendDigest,
  uintToBytes,
} from "../src/index.js";
import { FileEip5792Store } from "../src/node/index.js";

const CHAIN_ID = 84532n;
const account = `0x${"11".repeat(20)}` as Hex;
const target = `0x${"22".repeat(20)}` as Hex;
const callsHash = `0x${"33".repeat(32)}` as Hex;
const txHash = `0x${"44".repeat(32)}` as Hex;
const userOpHash = `0x${"55".repeat(32)}` as Hex;

const native: GlauxEip5792NativeBundle = {
  id: encodeEip5792BundleId(CHAIN_ID, "native", txHash),
  chainId: CHAIN_ID, account, atomic: true, callCount: 2, callsHash, validUntil: 2_000_000_000n,
  lane: "native", selector: SEL_SPEND, txHash, submitterAddress: target, submitterPaysGas: true, nonce: 7n,
  digest: spendDigest(account, CHAIN_ID, 7n, 2_000_000_000n, callsHash), fromBlock: 84n,
};
const userOp: GlauxEip5792UserOpBundle = {
  id: encodeEip5792BundleId(CHAIN_ID, "erc4337", userOpHash),
  // Wider than a JavaScript number: JSON must not round it.
  chainId: 2n ** 200n + 1n, account, atomic: true, callCount: 1, callsHash, validUntil: 2_000_000_000n,
  lane: "erc4337", selector: SEL_EXEC4337, entryPoint: ENTRYPOINT, userOpHash, paymasterSponsored: true, fromBlock: 0n,
};

function storePath(t: TestContext): string {
  const dir = mkdtempSync(join(tmpdir(), "glaux-eip5792-"));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  return join(dir, "bundles.json");
}

test("bundles and statuses persist across instances", t => {
  const path = storePath(t);
  const observer = new FileEip5792Store(path);
  new FileEip5792Store(path).save(native);
  new FileEip5792Store(path).save(userOp);
  assert.deepEqual(observer.get(native.id), { bundle: native, status: EIP5792_STATUS_PENDING });
  assert.deepEqual(observer.get(userOp.id.toUpperCase().replace("0X", "0x"))?.bundle, userOp);

  new FileEip5792Store(path).updateStatus(native.id, EIP5792_STATUS_CONFIRMED);
  assert.deepEqual(new FileEip5792Store(path).list(), [
    { bundle: native, status: EIP5792_STATUS_CONFIRMED }, { bundle: userOp, status: EIP5792_STATUS_PENDING },
  ]);

  assert.equal(observer.delete(native.id), true);
  assert.equal(observer.delete(native.id), false);
  assert.equal(new FileEip5792Store(path).get(native.id), undefined);
  assert.deepEqual(new FileEip5792Store(path).list().map(({ bundle }) => bundle.id), [userOp.id]);
});

test("a bundle without a search block keeps the field absent", t => {
  const path = storePath(t);
  const { fromBlock: _fromBlock, ...bundle } = native;
  new FileEip5792Store(path).save(bundle);
  assert.deepEqual(new FileEip5792Store(path).get(bundle.id)?.bundle, bundle);
});

test("a write replaces the file atomically, for its owner only, and leaves nothing behind", t => {
  const path = storePath(t);
  const store = new FileEip5792Store(path);
  store.save(native);
  const before = readFileSync(path);
  const fd = openSync(path, "r");
  try {
    store.save(userOp);
    // The reader of the previous file still sees all of it.
    assert.deepEqual(readFileSync(fd), before);
    assert.notDeepEqual(readFileSync(path), before);
  } finally {
    closeSync(fd);
  }
  assert.equal(statSync(path).mode & 0o777, 0o600);
  assert.deepEqual(readdirSync(join(path, "..")), ["bundles.json"]);
});

test("a repeated save changes nothing and another bundle under the same id is refused", t => {
  const path = storePath(t);
  const store = new FileEip5792Store(path);
  store.save(native);
  store.updateStatus(native.id, EIP5792_STATUS_CONFIRMED);
  const { ino } = statSync(path);
  store.save({ ...native });
  store.updateStatus(native.id, EIP5792_STATUS_CONFIRMED);
  assert.equal(statSync(path).ino, ino);
  assert.equal(store.get(native.id)?.status, EIP5792_STATUS_CONFIRMED);
  assert.throws(() => store.save({ ...native, txHash: userOpHash }), Eip5792Error);
  assert.throws(() => store.updateStatus(userOp.id, EIP5792_STATUS_CONFIRMED), Eip5792Error);
  assert.equal(statSync(path).ino, ino);
});

test("a missing file is an empty store before first use and an error afterwards", t => {
  const path = storePath(t);
  const store = new FileEip5792Store(path);
  assert.equal(store.get(native.id), undefined);
  assert.deepEqual(store.list(), []);
  assert.equal(store.delete(native.id), false);
  assert.equal(existsSync(path), false);

  const strict = new FileEip5792Store(path, { requireExisting: true });
  assert.throws(() => strict.list(), /store file not found/);
  assert.throws(() => strict.save(native), /store file not found/);
  assert.equal(existsSync(path), false);

  store.save(native);
  assert.equal(strict.list().length, 1);
  unlinkSync(path);
  for (const instance of [store, strict]) {
    assert.throws(() => instance.get(native.id), /store file not found/);
    assert.throws(() => instance.save(userOp), /store file not found/);
  }
  assert.deepEqual(readdirSync(join(path, "..")), []);
});

test("the bundle store refuses a symbolic link and cannot be reinitialized after it disappears", t => {
  const path = storePath(t);
  const target = join(path, "..", "original.json");
  new FileEip5792Store(target).save(native);
  const before = readFileSync(target);
  symlinkSync(target, path);

  const store = new FileEip5792Store(path);
  assert.throws(() => store.get(native.id), /symbolic link/);
  assert.throws(() => store.delete(native.id), /symbolic link/);
  assert.deepEqual(readFileSync(target), before);
  assert.equal(existsSync(`${path}.lock`), false);

  unlinkSync(path);
  assert.throws(() => store.list(), /store file not found/);
});

test("a corrupt or altered file is refused and left as it is", t => {
  const path = storePath(t);
  const store = new FileEip5792Store(path);
  store.save(native);
  store.save(userOp);
  const raw = readFileSync(path, "utf8");
  const parsed = JSON.parse(raw) as { bundles: unknown[] };
  for (const broken of [
    "", "{", "null", "{}", "[]", raw.slice(0, -2), `${raw} `, raw.replace("/v1", "/v2"),
    raw.replace(callsHash, txHash), raw.replace('"status":100', '"status":200'),
    `{"schema":null,${raw.slice(1)}`, `${JSON.stringify({ ...parsed, extra: true })}\n`,
    raw.replace('"bundle":{', '"bundle":{"__proto__":{"glauxPolluted":true},'),
    raw.replace('"bundle":{', '"bundle":{"constructor":{"prototype":{"glauxPolluted":true}},'),
    `${JSON.stringify({ ...parsed, bundles: [parsed.bundles[0], parsed.bundles[0]] })}\n`,
  ]) {
    assert.notEqual(broken, raw);
    writeFileSync(path, broken);
    for (const attempt of [
      () => store.get(native.id), () => store.list(), () => store.save(native),
      () => store.updateStatus(native.id, EIP5792_STATUS_CONFIRMED), () => store.delete(native.id),
    ]) {
      assert.throws(attempt, (error: unknown) => {
        assert.ok(error instanceof GlauxError);
        assert.match(error.message, /Invalid EIP-5792 bundle store file/);
        return true;
      });
    }
    assert.equal(readFileSync(path, "utf8"), broken);
    assert.equal(existsSync(`${path}.lock`), false);
    assert.equal(Object.hasOwn(Object.prototype, "glauxPolluted"), false);
  }
});

test("a lock blocks writes until it is removed and never blocks reads", t => {
  const path = storePath(t);
  const store = new FileEip5792Store(path);
  store.save(native);
  writeFileSync(`${path}.lock`, "2147483647\n");
  assert.throws(() => store.save(userOp), /Cannot acquire bundle store lock/);
  assert.equal(store.list().length, 1);
  assert.equal(readFileSync(`${path}.lock`, "utf8"), "2147483647\n");
  unlinkSync(`${path}.lock`);
  store.save(userOp);
  assert.equal(store.list().length, 2);
});

test("malformed bundles, ids, statuses and options are refused before anything is written", t => {
  const path = storePath(t);
  const store = new FileEip5792Store(path);
  for (const change of [
    { id: "0x" }, { chainId: 0n }, { account: "0x11" }, { atomic: false }, { callCount: 0 }, { validUntil: 0n },
    { lane: "other" }, { selector: SEL_EXEC4337 }, { nonce: 8n }, { submitterPaysGas: false }, { extra: 1 },
  ]) {
    const bundle = { ...native, ...change } as unknown as GlauxEip5792NativeBundle;
    assert.throws(() => store.save(bundle), GlauxError, Object.keys(change).join());
  }
  assert.throws(() => store.get("bundle"), CodecError);
  assert.throws(() => store.updateStatus(native.id, 600 as typeof EIP5792_STATUS_PENDING), CodecError);
  assert.throws(() => new FileEip5792Store(""), CodecError);
  assert.throws(() => new FileEip5792Store(path, { mustExist: true } as object), CodecError);
  assert.equal(existsSync(path), false);
});

// ---------------------------------------------------------------------------------------------------------------
// The adapter over the store.
// ---------------------------------------------------------------------------------------------------------------

const manifest = loadDeploymentManifest(TESTNET_CANDIDATE_K1_MANIFEST, { allowNonCanonical: true });

/** A network with one initialized account on which no batch is ever mined. */
function pendingChain(timestamp: () => bigint): Eip1193Provider {
  return {
    async request({ method, params }) {
      switch (method) {
        case "eth_chainId":
          return `0x${CHAIN_ID.toString(16)}`;
        case "eth_blockNumber":
          return "0x64";
        case "eth_getBlockByNumber":
          return { number: "0x64", timestamp: `0x${timestamp().toString(16)}` };
        case "eth_getCode":
          return bytesToHex(cloneRuntime(manifest.addresses.I));
        case "eth_getLogs":
          return [];
        case "eth_call": {
          const [call] = params as readonly [{ data: Hex }];
          return call.data === ABI_STATE ? bytesToHex(uintToBytes(ANCHORED, 32)) : ZERO_WORD;
        }
        default:
          throw new Error(`unexpected RPC method ${method}`);
      }
    },
  };
}

test("an adapter answers for a batch that an earlier adapter submitted", async t => {
  const path = storePath(t);
  let now = 1_700_000_000n;
  let submissions = 0;
  const start = (bundleStore?: FileEip5792Store) => new GlauxEip5792Adapter({
    chains: [{ chainId: CHAIN_ID, provider: pendingChain(() => now), manifest, allowNonCanonical: true }],
    getAccountStatus: () => ({ anchored: true, birthPqFingerprints: 0 }),
    sendUserOperation: () => {
      submissions++;
      return { userOpHash, validUntil: 1_700_000_600n };
    },
    ...(bundleStore === undefined ? {} : { bundleStore }),
  });
  const request = {
    version: EIP5792_VERSION, from: account, chainId: CHAIN_ID, calls: [{ to: target, minCallGas: 50_000 }],
  };

  const first = start(new FileEip5792Store(path));
  const { id } = await first.wallet_sendCalls(request);
  await assert.rejects(start().wallet_getCallsStatus(id), Eip5792RpcError);

  const restarted = start(new FileEip5792Store(path, { requireExisting: true }));
  assert.deepEqual(restarted.getBundle(id), first.getBundle(id));
  assert.equal((await restarted.wallet_getCallsStatus(id)).status, EIP5792_STATUS_PENDING);
  await assert.rejects(restarted.wallet_sendCalls({ ...request, id }), /already tracked/);
  now += 3_600n;
  assert.equal((await restarted.wallet_getCallsStatus(id)).status, EIP5792_STATUS_OFFCHAIN_FAILURE);
  assert.equal(new FileEip5792Store(path).get(id)?.status, EIP5792_STATUS_OFFCHAIN_FAILURE);
  assert.equal(submissions, 1);
});

const nativeReceipt: Eip5792Receipt = {
  transactionHash: native.txHash, blockHash: ZERO_WORD, blockNumber: "0x65", gasUsed: "0x5208",
  status: "0x1", logs: [{ address: account, topics: [native.digest], data: "0x" }],
};

function statusPollFixture(t: TestContext, bundle: GlauxEip5792NativeBundle | GlauxEip5792UserOpBundle = native) {
  const store = new FileEip5792Store(storePath(t));
  store.save(bundle);
  const chain = { timestamp: bundle.validUntil - 1n, receipt: null as Eip5792Receipt | null };
  const baseProvider = pendingChain(() => chain.timestamp);
  let holdNextReceipt: (() => Promise<Eip5792Receipt | null>) | undefined;
  const adapter = new GlauxEip5792Adapter({
    chains: [{
      chainId: CHAIN_ID, manifest, allowNonCanonical: true,
      provider: { async request(req) {
        if (req.method === "eth_getTransactionReceipt") {
          const hold = holdNextReceipt;
          holdNextReceipt = undefined;
          return hold === undefined ? chain.receipt : hold();
        }
        if (req.method === "eth_getLogs" && bundle.lane === "erc4337" && chain.receipt !== null) {
          return [{ transactionHash: chain.receipt.transactionHash }];
        }
        return baseProvider.request(req);
      } },
    }],
    bundleStore: store,
    getAccountStatus: () => ({ anchored: true, birthPqFingerprints: 0 }),
    sendNativeSpend: () => { throw new Error("unexpected submission during a status poll"); },
  });

  const poll = () => adapter.wallet_getCallsStatus(bundle.id);
  async function startHeldPoll() {
    let markRequested!: () => void;
    const requested = new Promise<void>(resolve => { markRequested = resolve; });
    let reply!: (receipt: Eip5792Receipt | null) => void;
    const response = new Promise<Eip5792Receipt | null>(resolve => { reply = resolve; });
    holdNextReceipt = () => {
      markRequested();
      return response;
    };
    const result = poll();
    await requested;
    return { result, reply };
  }
  return { adapter, chain, poll, startHeldPoll, storedStatus: () => store.get(bundle.id)?.status };
}

for (const status of [EIP5792_STATUS_CONFIRMED, EIP5792_STATUS_PENDING, EIP5792_STATUS_OFFCHAIN_FAILURE]) {
  test(`overlapping native polls keep the newer status ${status}`, async t => {
    const { chain, poll, startHeldPoll, storedStatus } = statusPollFixture(t);
    if (status !== EIP5792_STATUS_CONFIRMED) {
      chain.receipt = nativeReceipt;
      assert.equal((await poll()).status, EIP5792_STATUS_CONFIRMED);
    }

    const older = await startHeldPoll();
    chain.receipt = status === EIP5792_STATUS_CONFIRMED ? nativeReceipt : null;
    if (status === EIP5792_STATUS_OFFCHAIN_FAILURE) chain.timestamp = native.validUntil + 1n;
    const newer = await poll();
    assert.equal(newer.status, status);
    assert.deepEqual(newer.receipts, status === EIP5792_STATUS_CONFIRMED ? [nativeReceipt] : undefined);
    assert.equal(storedStatus(), status);

    older.reply(status === EIP5792_STATUS_CONFIRMED ? null : nativeReceipt);
    assert.deepEqual(await older.result, newer);
    assert.equal(storedStatus(), status);

    chain.receipt = null;
    chain.timestamp = native.validUntil - 1n;
    assert.equal((await poll()).status, EIP5792_STATUS_PENDING);
    assert.equal(storedStatus(), EIP5792_STATUS_PENDING);
  });
}

for (const status of [EIP5792_STATUS_PENDING, EIP5792_STATUS_OFFCHAIN_FAILURE]) {
  test(`overlapping ERC-4337 polls keep status ${status} and clear pre-reorg sponsorship`, async t => {
    const bundle = { ...userOp, chainId: CHAIN_ID };
    const { adapter, chain, poll, startHeldPoll, storedStatus } = statusPollFixture(t, bundle);
    const receipt: Eip5792Receipt = {
      ...nativeReceipt,
      logs: [{
        address: bundle.entryPoint,
        topics: [TOPIC_USER_OPERATION_EVENT, bundle.userOpHash, `0x${"00".repeat(12)}${account.slice(2)}`, ZERO_WORD],
        data: bytesToHex(concatBytes(uintToBytes(1n, 32), uintToBytes(1n, 32), uintToBytes(1n, 32), uintToBytes(1n, 32))),
      }],
    };
    function sponsorship() {
      const current = adapter.getBundle(bundle.id);
      assert.ok(current?.lane === "erc4337");
      return current.paymasterSponsored;
    }
    chain.receipt = receipt;
    assert.equal((await poll()).status, EIP5792_STATUS_CONFIRMED);
    assert.equal(sponsorship(), false);

    const older = await startHeldPoll();
    chain.receipt = null;
    if (status === EIP5792_STATUS_OFFCHAIN_FAILURE) chain.timestamp = bundle.validUntil + 1n;
    const newer = await poll();
    assert.equal(newer.status, status);
    assert.equal(newer.receipts, undefined);
    assert.equal(storedStatus(), status);
    assert.equal(sponsorship(), true);

    older.reply(receipt);
    const overtaken = await older.result;
    assert.equal(sponsorship(), true);
    assert.deepEqual(overtaken, newer);
    assert.equal(storedStatus(), status);
  });
}

test("the middle ticket records pending, overtakes the oldest receipt and leaves the newest ticket free to record", async t => {
  const { startHeldPoll, storedStatus } = statusPollFixture(t);
  const first = await startHeldPoll();
  const second = await startHeldPoll();
  const third = await startHeldPoll();

  second.reply(null);
  const middle = await second.result;
  assert.equal(middle.status, EIP5792_STATUS_PENDING);
  first.reply(nativeReceipt);
  assert.deepEqual(await first.result, middle);
  assert.equal(storedStatus(), EIP5792_STATUS_PENDING);

  third.reply(nativeReceipt);
  const newest = await third.result;
  assert.equal(newest.status, EIP5792_STATUS_CONFIRMED);
  assert.deepEqual(newest.receipts, [nativeReceipt]);
  assert.equal(storedStatus(), EIP5792_STATUS_CONFIRMED);
});

test("the newest pending ticket stays authoritative when both earlier tickets find receipts", async t => {
  const { startHeldPoll, storedStatus } = statusPollFixture(t);
  const first = await startHeldPoll();
  const second = await startHeldPoll();
  const third = await startHeldPoll();

  third.reply(null);
  const newest = await third.result;
  assert.equal(newest.status, EIP5792_STATUS_PENDING);
  first.reply(nativeReceipt);
  const oldest = await first.result;
  const statusAfterFirst = storedStatus();
  second.reply(nativeReceipt);
  assert.deepEqual(await second.result, newest);
  assert.deepEqual(oldest, newest);
  assert.equal(statusAfterFirst, EIP5792_STATUS_PENDING);
  assert.equal(storedStatus(), EIP5792_STATUS_PENDING);
});

function mutateStatusResult(result: WalletGetCallsStatusResult) {
  const receipts = result.receipts;
  const receipt = receipts?.[0];
  const log = receipt?.logs[0];
  assert.ok(receipts && receipt && log);
  // Deliberately mutate through the readonly types as a JavaScript caller can.
  Object.assign(log.topics, { 0: ZERO_WORD });
  Object.assign(log, { data: "0x01" });
  Object.assign(receipt.logs, { length: 0 });
  Object.assign(receipt, { status: "0x0" });
  Object.assign(receipts, { length: 0 });
  Object.assign(result, { status: EIP5792_STATUS_PENDING, receipts: [] });
}

test("a recording caller and two overtaken callers each receive an independent status result", async t => {
  const { chain, poll, startHeldPoll, storedStatus } = statusPollFixture(t);
  const first = await startHeldPoll();
  const second = await startHeldPoll();
  chain.receipt = nativeReceipt;
  const newest = await poll();
  assert.equal(newest.status, EIP5792_STATUS_CONFIRMED);
  assert.deepEqual(newest.receipts, [nativeReceipt]);
  const expected = structuredClone(newest);
  mutateStatusResult(newest);

  second.reply(null);
  const middle = await second.result;
  assert.deepEqual(middle, expected);
  mutateStatusResult(middle);

  first.reply(null);
  assert.deepEqual(await first.result, expected);
  assert.equal(storedStatus(), EIP5792_STATUS_CONFIRMED);
});

test("an unreadable store stops a batch before it is submitted, and a failed save is retried", async t => {
  const path = storePath(t);
  let submissions = 0;
  const start = () => new GlauxEip5792Adapter({
    chains: [{ chainId: CHAIN_ID, provider: pendingChain(() => 1_700_000_000n), manifest, allowNonCanonical: true }],
    getAccountStatus: () => ({ anchored: true, birthPqFingerprints: 0 }),
    sendUserOperation: () => {
      submissions++;
      // Another writer takes the lock while the batch is on its way.
      writeFileSync(`${path}.lock`, "");
      return { userOpHash, validUntil: 1_700_000_600n };
    },
    bundleStore: new FileEip5792Store(path),
  });
  const request = {
    version: EIP5792_VERSION, from: account, chainId: CHAIN_ID, calls: [{ to: target, minCallGas: 50_000 }],
  };
  writeFileSync(path, "{");
  await assert.rejects(start().wallet_sendCalls(request), /Invalid EIP-5792 bundle store file/);
  assert.equal(submissions, 0);
  unlinkSync(path);

  const adapter = start();
  const { id } = await adapter.wallet_sendCalls(request);
  assert.equal(submissions, 1);
  await assert.rejects(adapter.wallet_getCallsStatus(id), /Cannot acquire bundle store lock/);
  unlinkSync(`${path}.lock`);
  assert.equal((await adapter.wallet_getCallsStatus(id)).status, EIP5792_STATUS_PENDING);
  assert.equal(new FileEip5792Store(path).list().length, 1);
});

test("the built package exports the store next to the journal in both formats", t => {
  const path = storePath(t);
  const text = JSON.stringify(native, (_key, value: unknown) => (typeof value === "bigint" ? `${value}n` : value));
  const revive = `JSON.parse(${JSON.stringify(text)}, (_key, value) =>
    typeof value === "string" && /^[0-9]+n$/.test(value) ? BigInt(value.slice(0, -1)) : value)`;
  const writer = spawnSync(process.execPath, ["--input-type=module", "-e", `
    import { FileEip5792Store } from "@glaux-eth/sdk/node";
    new FileEip5792Store(process.argv[1]).save(${revive});
  `, path], { encoding: "utf8" });
  assert.equal(writer.status, 0, writer.stderr);
  const reader = spawnSync(process.execPath, ["--input-type=commonjs", "-e", `
    const { FileEip5792Store, FileJournalStore, assertNoRecoveryJournalConflict } = require("@glaux-eth/sdk/node");
    console.log(new FileEip5792Store(process.argv[1]).list()[0].bundle.id, typeof FileJournalStore, typeof assertNoRecoveryJournalConflict);
  `, path], { encoding: "utf8" });
  assert.equal(reader.status, 0, reader.stderr);
  assert.equal(reader.stdout.trim(), `${native.id} function function`);
});
