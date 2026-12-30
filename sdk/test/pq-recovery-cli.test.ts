// SPDX-License-Identifier: MIT

import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import {
  chmodSync, existsSync, linkSync, lstatSync, mkdtempSync, readFileSync, readdirSync, realpathSync, rmSync, symlinkSync, truncateSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test, { type TestContext } from "node:test";
import { fileURLToPath } from "node:url";

import {
  type Hex, type RecoveryDescriptor,
  DEFAULT_PROTOCOL_VERSION, DESCRIPTOR_SCHEMA, TESTNET_CANDIDATE_MANIFESTS, ZERO_ADDRESS, ZERO_WORD,
  bytesToHex, callsHash, decodeMigraCalldata, decodePqCertCalldata, decodePqCertificate, decodePqSpendCalldata,
  deploymentInitHash, encodeMigraCalldata, encodePqCertificate, encodePqSig, encodePqSpendCalldata,
  hashOpeningCommitment, hexToBytes, journalPositionKey,
  migraDigest, planMultichainFanout, pqRoot, pqcertDigest, pqcertkeyDigest, pqspendDigest,
  serializeRecoveryDescriptor, signSlhDsaSha2_128s, slhKeygen, verifyPqPair, verifyPqSig,
} from "../src/index.js";
import { FileJournalStore } from "../src/node/fileJournal.js";
import { hashText } from "../src/strict.js";
import { classicalBirth } from "./fixtures/classical-birth.js";

const sdk = fileURLToPath(new URL("../", import.meta.url));
const posix = process.platform !== "win32";

const SEED_TAGS = [0x31, 0x32, 0x33] as const;
const [first, second, third] = SEED_TAGS.map((tag) => slhKeygen(new Uint8Array(48).fill(tag))) as [Pair, Pair, Pair];
type Pair = ReturnType<typeof slhKeygen>;

const account = `0x${"ab".repeat(20)}` as Hex;
const payee = `0x${"02".repeat(20)}` as Hex;
const keyIds = [first.keyId, second.keyId, ZERO_WORD, ZERO_WORD];
const nextKeyIds = [first.keyId, second.keyId, third.keyId, ZERO_WORD];
const opening = { pqEpoch: 1, keyIds };
const root = pqRoot(1, keyIds);
const nextRoot = pqRoot(2, nextKeyIds);
const certDigest = pqcertDigest(account, root, nextRoot);
const noModule = { module: ZERO_ADDRESS, moduleCodeHash: ZERO_WORD, initPolicyHash: ZERO_WORD };

const certInput = { account, modePq: true, opening, newKeyIds: nextKeyIds };
const migraInput = { account, opening, ...noModule };
const spendInput = {
  account, chainId: "8453", opening, nonce: "7", validUntil: "1800000000",
  calls: [
    { to: payee, value: "0xde0b6b3a7640000", minCallGas: 21000, data: "0x" },
    { to: payee, value: "0", minCallGas: "60000", data: `0xa9059cbb${"00".repeat(64)}` },
  ],
};

/** The two keys, each in the variable of its side. */
const env = { TEST_SLOT_A: first.sk, TEST_SLOT_B: second.sk, TEST_SLOT_C: third.sk };

interface Signature { readonly role: string; readonly index: number; readonly pk: Hex; readonly sig: Hex; readonly pqSig: Hex }
type Output = Record<string, unknown> & {
  readonly status: string; readonly error: string; readonly digest: Hex; readonly callData?: Hex; readonly journal: string;
  readonly signatures: readonly Signature[];
};

/** Run the command and check that nothing it prints holds the secret half of a test key. */
function run(args: readonly string[], input?: unknown, extra: Readonly<Record<string, string>> = {}) {
  const result = spawnSync(process.execPath, ["--import", "tsx", "src/cli/main.ts", "pq-recovery", ...args], {
    cwd: sdk, input: typeof input === "string" ? input : JSON.stringify(input ?? {}), encoding: "utf8",
    env: { ...process.env, ...env, ...extra }, timeout: 30_000,
  });
  assert.ifError(result.error);
  for (const tag of SEED_TAGS) {
    const secretHalf = tag.toString(16).repeat(32);
    assert.ok(!(result.stdout + result.stderr).includes(secretHalf), "the output holds secret key bytes");
  }
  return result;
}

function runJson(args: readonly string[], input: unknown, status = 0, extra?: Readonly<Record<string, string>>): Output {
  const result = run([...args, "--json", "-"], input, extra);
  assert.equal(result.status, status, result.stdout + result.stderr);
  assert.equal(result.stderr, "");
  assert.equal(result.stdout.trim().split("\n").length, 1);
  return JSON.parse(result.stdout) as Output;
}

function tempDir(t: TestContext): string {
  const dir = mkdtempSync(join(tmpdir(), "pq-recovery-"));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  return dir;
}

function preload(code: string): Record<string, string> {
  const source = `
    import fs from "node:fs";
    import { syncBuiltinESMExports } from "node:module";
    ${code}
    syncBuiltinESMExports();
  `;
  return { NODE_OPTIONS: `--import=data:text/javascript,${encodeURIComponent(source)}` };
}

/** Give the subprocess an earlier or different descriptor stat without timing-dependent filesystem changes. */
function descriptorStat(file: string, field: "ino" | "size" | "nlink", value: bigint): Record<string, string> {
  const { dev, ino } = lstatSync(file, { bigint: true });
  return preload(`
    const fstat = fs.fstatSync;
    fs.fstatSync = (fd, ...args) => {
      const stat = fstat(fd, ...args);
      if (stat.dev === ${dev}n && stat.ino === ${ino}n) stat.${field} = ${value}n;
      return stat;
    };
  `);
}

const without = (value: Record<string, unknown>, field: string): Record<string, unknown> =>
  Object.fromEntries(Object.entries(value).filter(([key]) => key !== field));

test("help lists pq-recovery, and every subcommand prints its usage", () => {
  const top = spawnSync(process.execPath, ["--import", "tsx", "src/cli/main.ts", "--help"], { cwd: sdk, encoding: "utf8" });
  assert.equal(top.status, 0, top.stderr);
  assert.match(top.stdout, /^\s+glaux-sdk pq-recovery plan\|pq-cert\|migra\|pq-spend \[options\] <input\.json\|->$/m);
  for (const args of [["--help"], ["-h"], ["plan", "--help"], ["pq-cert", "-h"], ["migra", "--help"], ["pq-spend", "--help"]]) {
    const result = run(args);
    assert.equal(result.status, 0, result.stderr);
    assert.match(result.stdout, /^Usage: glaux-sdk pq-recovery plan/);
  }
});

test("usage errors exit 2", () => {
  for (const args of [
    [], ["bogus"], ["plan"], ["plan", "-", "-"], ["plan", "--bogus", "-"], ["plan", "--journal", "x", "-"],
    ["pq-cert", "--sk-env-a", "TEST_SLOT_A", "-"], ["migra", "--sk-env", "TEST_SLOT_A", "-"],
    ["pq-spend", "--digest-only", "--digest-only", "-"], ["plan", "/nonexistent/input.json"],
    ["plan", ""], ["plan", "-h", "--help"], ["plan", "--help", "-", "-"],
  ]) {
    const result = run(args, spendInput);
    assert.equal(result.status, 2, args.join(" "));
    assert.match(result.stderr, /^pq_recovery: ERROR/);
    assert.equal(result.stdout, "");
  }
});

test("flag values and conflicts are validated before digest-only, and -- ends option parsing", (t) => {
  for (const flags of [
    ["-", "--journal"], ["--journal", "--unsafe-no-journal"], ["--journal=--unsafe-no-journal"],
    ["--sk-file="], ["--journal", "one", "--journal=two"],
    ["--journal", "one", "--unsafe-no-journal"], ["--sk-file", "one", "--sk-env", "TEST_SLOT_A"],
  ]) {
    assert.equal(runJson(["pq-cert", "--digest-only", ...flags], certInput, 2).status, "ERROR");
  }
  assert.match(runJson(["migra", "--digest-only", "--sig-a", "0x00", "--sk-env-a", "TEST_SLOT_A"], migraInput, 2).error,
    /exclusive/);
  const args = ["pq-cert", "--digest-only", "--json"];
  assert.equal(run([...args, "--", "-"], certInput).stdout, run([...args, "-"], certInput).stdout);
  const failure = run(["pq-cert", "--digest-only", "--", "--json", "-"], certInput);
  assert.equal(failure.status, 2);
  assert.equal(failure.stdout, "");
  assert.match(failure.stderr, /supply exactly one input/);

  const file = join(tempDir(t), "--json");
  writeFileSync(file, JSON.stringify(certInput));
  assert.equal(run([...args, "--", file]).stdout, run([...args, "-"], certInput).stdout);
  for (const flags of [["--help", "--json"], ["--json", "-h"], ["pq-cert", "--json", "--help"]]) {
    const result = run(flags);
    assert.equal(result.status, 0);
    assert.equal(result.stderr, "");
    assert.equal(result.stdout.trimEnd().split("\n").length, 1);
    assert.match(JSON.parse(result.stdout).help, /^Usage: glaux-sdk pq-recovery plan/);
  }
});

async function planFixture(version: keyof typeof TESTNET_CANDIDATE_MANIFESTS = DEFAULT_PROTOCOL_VERSION) {
  const manifest = TESTNET_CANDIDATE_MANIFESTS[version];
  const initHash = deploymentInitHash(manifest);
  const birth = await classicalBirth(initHash);
  const descriptor: RecoveryDescriptor = {
    schema: DESCRIPTOR_SCHEMA, protocol_version: version, account: birth.account,
    deployment: {
      deployer: manifest.deployer, implementation: manifest.addresses.I, entry: manifest.addresses.Entry,
      p256_soft: manifest.addresses.F, slh_verifier: manifest.addresses.V, checks: manifest.addresses.C,
      cold: manifest.addresses.R, init_hash: initHash,
    },
    // An integer that a double cannot hold: the descriptor writes it as a bare JSON number.
    birth: { commitment: birth.commitment, segment_bytes: birth.birthSegment,
      anchor: { chain_id: 2n ** 60n + 1n, block_number: 5n, tx_hash: `0x${"77".repeat(32)}` } },
    updates: [], pq_changes: [], snapshots: [],
  };
  const text = (targets: string, options = ""): string =>
    `{"descriptor":${serializeRecoveryDescriptor(descriptor)},"targets":${targets}${options}}`;
  return { descriptor, manifest, text };
}

test("plan matches the library for fresh, synced and diverged copies", async () => {
  const { descriptor, manifest, text } = await planFixture();
  const copy = { anchored: false, updateNonce: 0, pqEpoch: 0, modePq: false };
  const expected = planMultichainFanout(descriptor, [
    { ...copy, chainId: 1n }, { ...copy, chainId: 2n ** 64n, anchored: true }, { ...copy, chainId: 10n, anchored: true, updateNonce: 1 },
  ]);
  assert.deepEqual(expected.targets.map((target) => target.status), ["catch_up", "synced", "diverged"]);
  const input = text(JSON.stringify([
    { ...copy, chainId: 1 }, { ...copy, chainId: "0x10000000000000000", anchored: true },
    { ...copy, chainId: "10", anchored: true, updateNonce: "1" },
  ]), `,"options":{"now":"1700000000","allowNonCanonical":true,"trustedManifest":${JSON.stringify(manifest)}}`);

  const out = runJson(["plan"], input);
  assert.equal(out.status, "PLANNED");
  assert.equal(out["account"], descriptor.account);
  assert.deepEqual(out["targets"], expected.targets.map((target) => ({ ...target, chainId: target.chainId.toString() })));
  assert.equal(run(["plan", "--json", "-"], input).stdout, run(["plan", "--json", "-"], input).stdout);

  const human = run(["plan", "-"], input);
  assert.equal(human.status, 0, human.stderr);
  assert.match(human.stdout, /^chain 1: catch_up, 1 calls$/m);
  assert.match(human.stdout, new RegExp(`^  1\\. initialize to ${descriptor.deployment.entry}, [0-9]+ bytes`, "m"));
  assert.match(human.stdout, /^chain 18446744073709551616: synced, 0 calls$/m);
  assert.match(human.stdout, /^chain 10: diverged, 0 calls\n  \S/m);
});

test("plan refuses lossy numbers, malformed integers, duplicate keys and unknown fields", async () => {
  const { manifest, text } = await planFixture();
  const target = (chainId: string, rest = ""): string =>
    `[{"chainId":${chainId},"anchored":false,"updateNonce":0,"pqEpoch":0,"modePq":false${rest}}]`;
  assert.equal(run(["plan", "-"], text(target("1"))).status, 0);
  for (const input of [
    text(target("9007199254740993")), text(target("1.0")), text(target("1e3")), text(target("-1")), text(target("01")),
    text(target('"01"')), text(target('"-1"')), text(target('"1.5"')), text(target('""')), text(target("0")), text(target("true")),
    text(target("1", ',"chainId":2')), text(target("1", ',"extra":1')), text(target("1"), ',"extra":1'),
    text(target("1"), ',"options":{"extra":1}'), text(target("1"), ',"options":null'),
    text("{}"), "{not json", "[]", '{"targets":[]}',
  ]) {
    const out = runJson(["plan"], input, 2);
    assert.equal(out.status, "ERROR");
  }
  const options = (trustedManifest: string): string =>
    `,"options":{"allowNonCanonical":true,"trustedManifest":${trustedManifest}}`;
  const manifestJson = JSON.stringify(manifest);
  const planWithTextManifest = (json: string, status = 0): Output =>
    runJson(["plan"], text(target("1"), options(JSON.stringify(json))), status);
  assert.deepEqual(planWithTextManifest(manifestJson), runJson(["plan"], text(target("1"), options(manifestJson))));
  assert.match(planWithTextManifest("{not json", 2).error, /options\.trustedManifest JSON/);
  assert.match(planWithTextManifest("null", 2).error, /trustedManifest must be an object/);
  const duplicate = manifestJson.replace(/^\{/, '{"canonical":false,');
  assert.match(runJson(["plan"], text(target("1"), options(duplicate)), 2).error, /duplicate key/);
  assert.match(planWithTextManifest(duplicate, 2).error, /duplicate key/);
  for (const field of ["__proto__", "constructor", "prototype"]) {
    const prototypeField = manifestJson.replace(/^\{/, `{"${field}":{},`);
    assert.match(runJson(["plan"], text(target("1"), options(prototypeField)), 2).error, /forbidden prototype field/);
    assert.match(planWithTextManifest(prototypeField, 2).error, /forbidden prototype field/);
  }
  const secretField = manifestJson.replace(/^\{/, '{"secretKey":null,');
  assert.match(planWithTextManifest(secretField, 2).error, /must not carry a secret key/);
  const lossyInteger = manifestJson.replace('"deployable":true', '"deployable":9007199254740993');
  assert.match(planWithTextManifest(lossyInteger, 2).error, /above 2\^53 - 1/);
  assert.match(runJson(["plan"], text(target("1", ',"\\u0063hainId":2')), 2).error, /duplicate key/);
});

test("plan pins both candidate deployments and requires a noncanonical manifest opt-in", async () => {
  const targets = '[{"chainId":1,"anchored":false,"updateNonce":0,"pqEpoch":0,"modePq":false}]';
  for (const [family, version] of [["k1", "0.6.0"], ["k2", "0.15.0"]] as const) {
    const { text } = await planFixture(version);
    const manifest = readFileSync(new URL(`../../deploy/glaux-${family}-testnet-candidate.json`, import.meta.url), "utf8");
    const options = (trustedManifest: string, allowNonCanonical?: boolean): string =>
      `,"options":${JSON.stringify({ trustedManifest, allowNonCanonical })}`;
    assert.match(runJson(["plan"], text(targets, options(manifest)), 2).error, /not canonical/);
    assert.deepEqual(runJson(["plan"], text(targets, options(manifest, true))), runJson(["plan"], text(targets)));
    const retagged = manifest.replace(/"canonical":\s*false/, '"canonical": true');
    assert.match(runJson(["plan"], text(targets, options(retagged, true)), 2).error, /known non-canonical/);
    assert.match(runJson(["plan"], text(targets, options(manifest + "{}", true)), 2).error, /after the JSON value/);
  }
});

test("pq-cert --digest-only needs no key and no journal", () => {
  const out = runJson(["pq-cert", "--digest-only"], certInput);
  assert.equal(out.status, "DIGEST_ONLY");
  assert.equal(out.digest, certDigest);
  assert.equal(out["oldPqRoot"], root);
  assert.equal(out["newPqRoot"], nextRoot);
  assert.deepEqual(out["possessionDigests"], [
    { index: 2, digest: pqcertkeyDigest(account, root, nextRoot, 2, third.keyId) },
  ]);
  assert.equal(out.signatures, undefined);
  const human = run(["pq-cert", "--digest-only", "-"], certInput);
  assert.match(human.stdout, new RegExp(`^digest ${certDigest}$`, "m"));
});

test("pq-cert refuses malformed certificates", () => {
  for (const patch of [
    { account: "0xab" }, { modePq: "true" }, { modePq: false }, { newKeyIds: keyIds.slice(0, 3) }, { extra: 1 },
    { opening: { ...opening, pqEpoch: 0 } }, { opening: { ...opening, pqEpoch: "4294967295" } },
    { opening: { ...opening, salt: ZERO_WORD } }, { opening: { pqEpoch: 1, keyIds: [first.keyId, ZERO_WORD, ZERO_WORD, ZERO_WORD] } },
    { newKeyIds: [first.keyId, first.keyId, ZERO_WORD, ZERO_WORD] }, { newKeyIds: [first.keyId, ZERO_WORD, ZERO_WORD, ZERO_WORD] },
  ]) {
    runJson(["pq-cert", "--digest-only"], { ...certInput, ...patch }, 2);
  }
});

test("pq-cert collects one signature per key, then assembles the calldata of both modes", (t) => {
  const journal = join(tempDir(t), "journal.json");
  const sign = (name: string, input: unknown): Output => runJson(["pq-cert", "--journal", journal, "--sk-env", name], input);

  const one = sign("TEST_SLOT_A", { ...certInput, signerIndex: 0 });
  assert.equal(one.status, "PARTIAL");
  assert.equal(one.journal, "reserved");
  assert.equal(one.callData, undefined);
  assert.deepEqual(one["missing"], { reserveSignatures: 1, possessionProofs: [2] });
  assert.equal(new FileJournalStore(journal).get(
    journalPositionKey({ kind: "pqCert", account, oldPqRoot: root, payloadHash: certDigest }).key), certDigest);

  const two = sign("TEST_SLOT_C", { ...certInput, signatures: one.signatures.map((s) => s.pqSig) });
  assert.equal(two.status, "PARTIAL");
  assert.equal(two.journal, "existing");
  assert.deepEqual(two["missing"], { reserveSignatures: 1, possessionProofs: [] });
  assert.deepEqual(two.signatures.map((s) => [s.role, s.index]), [["reserve", 0], ["possession", 2]]);

  const done = sign("TEST_SLOT_B", { ...certInput, signatures: two.signatures.map((s) => s.pqSig) });
  assert.equal(done.status, "COMPLETE");
  const batch = decodePqCertCalldata(done.callData!, true);
  const certificate = batch.certificates[0]!;
  assert.ok(verifyPqPair(certDigest, keyIds, certificate.pair));
  assert.ok(verifyPqSig(pqcertkeyDigest(account, root, nextRoot, 2, third.keyId), third.keyId, certificate.proofs[0]!));
  assert.deepEqual(decodePqCertificate(done["certificate"] as Hex), certificate);

  // The signatures do not depend on the opening: the classical form is assembled without a key or a journal.
  const signatures = done.signatures.map((s) => s.pqSig);
  const hashOpening = { ...opening, n: 3, slotHashes: ["51", "52", "53"].map((byte) => `0x${byte.repeat(32)}` as Hex), salt: ZERO_WORD };
  const classical = runJson(["pq-cert"], { ...certInput, modePq: false, opening: hashOpening, signatures });
  assert.equal(classical.status, "COMPLETE");
  assert.equal(classical.journal, "not-needed");
  assert.equal(classical["commitment"], hashOpeningCommitment(hashOpening));
  assert.deepEqual(decodePqCertCalldata(classical.callData!, false).certificates[0]!.opening, hashOpening);

  // A repeated signature, a signature of another certificate and a key at another slot are refused.
  runJson(["pq-cert"], { ...certInput, signatures: [signatures[0], signatures[0]] }, 2);
  runJson(["pq-cert"], { ...certInput, newKeyIds: keyIds, signatures: [signatures[0]] }, 2);
  runJson(["pq-cert", "--journal", journal, "--sk-env", "TEST_SLOT_A"], { ...certInput, signerIndex: 1 }, 2);
  runJson(["pq-cert", "--journal", journal, "--sk-env", "TEST_SLOT_C"], { ...certInput, newKeyIds: keyIds }, 2);
});

test("a conflicting journal entry stops pq-cert and migra with exit 1 before any signature", (t) => {
  const dir = tempDir(t);
  const journal = join(dir, "journal.json");
  const other = `0x${"44".repeat(32)}` as Hex;
  const store = new FileJournalStore(journal);
  store.reserveOrVerify({ kind: "pqCert", account, oldPqRoot: root, payloadHash: other });
  store.reserveOrVerify({ kind: "migra", account, pqRoot: root, payloadHash: other });
  const before = readFileSync(journal, "utf8");
  for (const [args, input] of [
    [["pq-cert", "--sk-env", "TEST_SLOT_A"], certInput],
    [["migra", "--sk-env-a", "TEST_SLOT_A"], { ...migraInput, indexA: 0 }],
  ] as const) {
    const out = runJson([...args, "--journal", journal], input, 1);
    assert.equal(out.status, "EQUIVOCATION");
    assert.deepEqual(Object.keys(out).sort(), ["error", "status"]);
    const human = run([...args, "--journal", journal, "-"], input);
    assert.equal(human.status, 1);
    assert.equal(human.stdout, "");
    assert.match(human.stderr, /^pq_recovery: EQUIVOCATION/);
  }
  assert.equal(readFileSync(journal, "utf8"), before);

  // A held lock and a damaged journal fail closed.
  writeFileSync(`${journal}.lock`, "");
  runJson(["pq-cert", "--sk-env", "TEST_SLOT_A", "--journal", journal], certInput, 2);
  const damaged = join(dir, "damaged.json");
  writeFileSync(damaged, before.replace("44", "45"));
  runJson(["pq-cert", "--sk-env", "TEST_SLOT_A", "--journal", damaged], certInput, 2);
});

test("all three signing commands keep their reservations after signing fails", (t) => {
  const dir = tempDir(t);
  const journal = join(dir, "journal.json");
  const spendJournal = join(dir, "spend.json");
  // Keep the public half and damage the secret half: the key passes the slot check and its signature does not verify.
  const damaged = `0x${"32".repeat(16)}${first.sk.slice(34)}`;
  const files = [
    ["pq-cert", "--sk-env", journal, certInput],
    ["migra", "--sk-env-a", journal, { ...migraInput, indexA: 0 }],
    ["pq-spend", "--sk-env-a", spendJournal, { ...spendInput, indexA: 0 }],
  ] as const;
  for (const [command, keyOption, path, input] of files) {
    const out = runJson([command, "--journal", path, keyOption, "TEST_DAMAGED"], input, 2, { TEST_DAMAGED: damaged });
    assert.match(out.error, /does not verify/);
    assert.equal(out.signatures, undefined);
  }
  const store = new FileJournalStore(journal, { requireExisting: true });
  assert.equal(store.get(journalPositionKey({ kind: "pqCert", account, oldPqRoot: root, payloadHash: certDigest }).key), certDigest);
  const digest = migraDigest(account, root, ZERO_ADDRESS, ZERO_WORD, ZERO_WORD);
  assert.equal(store.get(journalPositionKey({ kind: "migra", account, pqRoot: root, payloadHash: digest }).key), digest);
  const spendHash = runJson(["pq-spend", "--digest-only"], spendInput).digest;
  assert.deepEqual(JSON.parse(readFileSync(spendJournal, "utf8")).entries, [[`${account}:8453:7`, spendHash]]);
});

test("signing requires a journal or an explicit opt-out, and never both", (t) => {
  const journal = join(tempDir(t), "journal.json");
  for (const [args, input] of [
    [["pq-cert", "--sk-env", "TEST_SLOT_A"], certInput],
    [["migra", "--sk-env-a", "TEST_SLOT_A"], { ...migraInput, indexA: 0 }],
    [["pq-spend", "--sk-env-a", "TEST_SLOT_A"], { ...spendInput, indexA: 0 }],
  ] as const) {
    assert.match(runJson(args, input, 2).error, /--journal FILE is required/);
    assert.match(runJson([...args, "--journal", journal, "--unsafe-no-journal"], input, 2).error, /exclusive/);
    assert.equal(runJson([...args, "--journal", ""], input, 2).status, "ERROR");
  }
  assert.match(runJson(["pq-cert", "--sk-env", "TEST_SLOT_A", "--journal", journal],
    { ...certInput, signatures: null }, 2).error, /signatures must be an array/);
  assert.ok(!existsSync(journal));
});

test("secret keys are refused in arguments and in the JSON input, and never printed", () => {
  const bare = first.sk.slice(2);
  for (const args of [
    ["pq-cert", "--sk", first.sk], ["pq-cert", `--sk=${first.sk}`], ["migra", "--sk-a", first.sk], ["pq-spend", `--secret-key=${bare}`],
  ]) {
    assert.match(runJson([...args, "--unsafe-no-journal"], certInput, 2).error, /never accepted as an argument/);
  }
  for (const patch of [{ sk: first.sk }, { secretKey: first.sk }, { secret_key_a: first.sk }, { opening: { ...opening, privateKey: bare } }]) {
    for (const command of ["plan", "pq-cert", "migra", "pq-spend"]) {
      assert.match(runJson([command], { ...certInput, ...patch }, 2).error, /must not carry a secret key/);
    }
  }
  // A key given in place of a name or a path is not repeated in the message. `run` checks both streams.
  for (const args of [
    ["pq-cert", "--unsafe-no-journal", "--sk-env", first.sk, "-"], ["pq-cert", "--unsafe-no-journal", "--sk-env", `K${bare}`, "-"],
    ["pq-cert", "--unsafe-no-journal", "--sk-file", first.sk, "-"], ["pq-cert", "--digest-only", first.sk], ["pq-cert", "--digest-only", bare],
  ]) {
    assert.equal(run(args, certInput).status, 2);
  }
  assert.equal(run(["pq-cert", "--digest-only", "-"], first.sk).status, 2);
  assert.match(runJson(["pq-cert", "--digest-only", `--journal=${first.sk}`], certInput, 2).error,
    /never accepted as an argument/);
  const diagnostic = run(["pq-cert", "--digest-only", "-"], { ...certInput, ["line\n\u001b[0m"]: true });
  assert.equal(diagnostic.status, 2);
  assert.equal(diagnostic.stderr.trimEnd().split("\n").length, 1);
  assert.ok(!diagnostic.stderr.includes("\u001b"));
});

test("usage and JSON diagnostics omit untrusted arguments, names and credential values", () => {
  const phrase = "sample recovery passphrase";
  const endpoint = "https://sample-user:sample-password@example.invalid/rpc?token=sample-token";
  const cases: readonly [readonly string[], unknown, RegExp][] = [
    [["--unknown", endpoint], certInput, /unknown option/],
    [[`--${phrase}`], certInput, /unknown option/],
    [[], { ...certInput, [phrase]: endpoint }, /unknown field/],
    [[], `{${JSON.stringify(endpoint)}:0,${JSON.stringify(endpoint)}:1}`, /duplicate key/],
  ];
  for (const [flags, input, pattern] of cases) {
    const args = ["pq-cert", "--digest-only", ...flags];
    const human = run([...args, "-"], input);
    const result = runJson(args, input, 2);
    assert.equal(human.status, 2);
    assert.equal(human.stdout, "");
    assert.match(human.stderr, pattern);
    assert.match(result.error, pattern);
    for (const secret of [phrase, "sample-user", "sample-password", "sample-token"]) {
      assert.ok(!human.stderr.includes(secret) && !result.error.includes(secret));
    }
  }
});

test("a key source must hold one well-formed key of the reserve", (t) => {
  const args = ["pq-cert", "--unsafe-no-journal"];
  assert.match(runJson([...args, "--sk-env", "TEST_UNSET"], certInput, 2).error, /not set/);
  for (const value of [first.sk.slice(0, -2), `${first.sk}00`, `${first.sk.slice(0, -1)}g`]) {
    assert.match(runJson([...args, "--sk-env", "TEST_BAD"], certInput, 2, { TEST_BAD: value }).error, /64-byte secret key/);
  }
  const file = join(tempDir(t), "slot");
  writeFileSync(file, first.sk, { mode: 0o600 });
  assert.match(runJson([...args, "--sk-env", "TEST_SLOT_A", "--sk-file", file], certInput, 2).error, /exclusive/);
  assert.match(runJson(["migra", "--unsafe-no-journal", "--sk-env-a", "TEST_SLOT_B"], { ...migraInput, indexA: 0 }, 2).error,
    /not the key of reserve slot 0/);
  assert.match(runJson(["migra", "--unsafe-no-journal", "--sk-env-a", "TEST_SLOT_A"], { ...migraInput, indexA: 3 }, 2).error, /empty/);
});

test("a key file must be a private regular file", { skip: !posix }, (t) => {
  const dir = tempDir(t);
  const file = join(dir, "slot");
  const args = ["pq-cert", "--unsafe-no-journal", "--sk-file"];
  writeFileSync(file, `${first.sk}\n`);
  for (const mode of [0o644, 0o640, 0o604, 0o610]) {
    chmodSync(file, mode);
    assert.match(runJson([...args, file], certInput, 2).error, /open to group or others/);
  }
  chmodSync(file, 0o600);
  const link = join(dir, "link");
  symlinkSync(file, link);
  assert.match(runJson([...args, link], certInput, 2).error, /regular file/);
  const hardlink = join(dir, "hardlink");
  linkSync(file, hardlink);
  assert.match(runJson([...args, file], certInput, 2).error, /single link/);
  rmSync(hardlink);
  assert.match(runJson([...args, file], certInput, 2, descriptorStat(file, "nlink", 2n)).error, /changed/);
  assert.match(runJson([...args, dir], certInput, 2).error, /regular file/);
  assert.match(runJson([...args, join(dir, "missing")], certInput, 2).error, /ENOENT/);
  writeFileSync(file, `${first.sk}${" ".repeat(400)}`);
  assert.match(runJson([...args, file], certInput, 2).error, /too long/);
  assert.match(runJson([...args, file], certInput, 2, descriptorStat(file, "size", 256n)).error, /too long/);
});

test("migra signs with two keys, signs one side alone and assembles existing signatures", (t) => {
  const dir = tempDir(t);
  const journal = join(dir, "journal.json");
  const digest = migraDigest(account, root, ZERO_ADDRESS, ZERO_WORD, ZERO_WORD);
  assert.equal(runJson(["migra", "--digest-only"], migraInput).digest, digest);

  // Side A holds the higher slot: the pair is put in the order the account requires. One key file is raw bytes.
  const file = join(dir, "slot");
  writeFileSync(file, hexToBytes(second.sk), { mode: 0o600 });
  const full = runJson(["migra", "--journal", journal, "--sk-file-a", file, "--sk-env-b", "TEST_SLOT_A"],
    { ...migraInput, indexA: 1, indexB: 0 });
  assert.equal(full.status, "COMPLETE");
  assert.equal(full.journal, "reserved");
  const decoded = decodeMigraCalldata(full.callData!);
  assert.deepEqual(decoded.opening, opening);
  assert.deepEqual(decoded.certificates, []);
  assert.equal(bytesToHex(encodeMigraCalldata(decoded)), full.callData);
  assert.deepEqual([decoded.pair.a.index, decoded.pair.b.index], [0, 1]);
  assert.ok(verifyPqPair(digest, keyIds, decoded.pair));

  const partial = runJson(["migra", "--journal", journal, "--sk-env-a", "TEST_SLOT_A"], { ...migraInput, indexA: 0 });
  assert.equal(partial.status, "PARTIAL");
  assert.equal(partial.journal, "existing");
  assert.equal(partial.digest, digest);
  assert.equal(partial.callData, undefined);
  assert.equal(partial.signatures.length, 1);
  assert.ok(verifyPqSig(digest, first.keyId, partial.signatures[0]!));

  // One encoded signature and one bare signature with its public value. No key, so no journal.
  const [low, high] = full.signatures as [Signature, Signature];
  const sides = { ...migraInput, indexA: 0, indexB: 1 };
  const assembled = runJson(["migra", "--sig-a", low.pqSig, "--sig-b", high.sig], { ...sides, pkB: high.pk });
  assert.equal(assembled.status, "COMPLETE");
  assert.equal(assembled.journal, "not-needed");
  assert.equal(assembled.callData, full.callData);

  // One key beside one existing signature.
  const mixed = runJson(["migra", "--journal", journal, "--sk-env-a", "TEST_SLOT_A", "--sig-b", high.pqSig], sides);
  assert.equal(mixed.status, "COMPLETE");
  assert.ok(verifyPqPair(digest, keyIds, decodeMigraCalldata(mixed.callData!).pair));

  const forged = `${low.pqSig.slice(0, -2)}${low.pqSig.endsWith("00") ? "01" : "00"}`;
  const refused: Array<[RegExp, string[], Record<string, unknown>]> = [
    [/different reserve slots/, ["--sig-a", low.pqSig, "--sig-b", low.pqSig], { ...sides, indexB: 0 }],
    [/not a signature of this digest/, ["--sig-a", forged], sides],
    [/for reserve slot 1, not 0/, ["--sig-a", high.pqSig], sides],
    [/input\.pkB/, ["--sig-b", high.sig], sides],
    [/does not match input\.pkB/, ["--sig-b", high.pqSig], { ...sides, pkB: first.pk }],
    [/does not match input\.pkA/, ["--sk-env-a", "TEST_SLOT_A", "--unsafe-no-journal"], { ...sides, pkA: second.pk }],
    [/input\.indexB/, ["--sig-a", low.pqSig], { ...migraInput, indexA: 0, indexB: null }],
    [/bytes, got/, ["--sig-a", "0x00"], sides],
    [/input\.indexA/, ["--sig-a", low.pqSig], migraInput],
    [/exclusive/, ["--sig-a", low.pqSig, "--sk-env-a", "TEST_SLOT_A", "--unsafe-no-journal"], sides],
    [/give a key or a signature/, [], sides],
    [/not a signature of this digest/, ["--sig-a", low.pqSig], { ...sides, opening: { ...opening, pqEpoch: 2 } }],
  ];
  for (const [pattern, flags, input] of refused) assert.match(runJson(["migra", ...flags], input, 2).error, pattern);
  runJson(["migra", "--digest-only"], { ...migraInput, moduleCodeHash: root }, 2);
});

test("migra checks the certificates it carries", () => {
  const leg = (key: Pair, index: number, digest: Hex) =>
    ({ index, pk: key.pk, sig: bytesToHex(signSlhDsaSha2_128s(key.sk, digest, { deterministic: true })) });
  const pair = { a: leg(first, 0, certDigest), b: leg(second, 1, certDigest) };
  const proof = leg(third, 2, pqcertkeyDigest(account, root, nextRoot, 2, third.keyId));
  const carried = { opening, newKeyIds: nextKeyIds, pair, proofs: [proof] };
  const certificate = bytesToHex(encodePqCertificate(carried));
  const input = { ...migraInput, opening: { pqEpoch: 2, keyIds: nextKeyIds }, certificates: [certificate] };
  const args = ["migra", "--digest-only"];
  const out = runJson(args, input);
  assert.equal(out["certificateCount"], 1);
  assert.equal(out.digest, migraDigest(account, nextRoot, ZERO_ADDRESS, ZERO_WORD, ZERO_WORD));

  assert.match(runJson(args, { ...input, opening }, 2).error, /does not lead to/);
  assert.match(runJson(args, { ...input, account: payee }, 2).error, /does not verify/);
  assert.match(runJson(args, { ...input, certificates: [certificate, certificate] }, 2).error, /does not lead to/);
  assert.match(runJson(args, { ...input, certificates: null }, 2).error, /certificates must be an array/);
  const wrongProof = bytesToHex(encodePqCertificate({ ...carried, proofs: [{ ...proof, sig: pair.a.sig }] }));
  assert.match(runJson(args, { ...input, certificates: [wrongProof] }, 2).error, /does not verify/);
  runJson(args, { ...input, certificates: [`${certificate}00`] }, 2);

  const signed = runJson(["migra", "--unsafe-no-journal", "--sk-env-a", "TEST_SLOT_A", "--sk-env-b", "TEST_SLOT_B"],
    { ...input, indexA: 0, indexB: 1 });
  const decoded = decodeMigraCalldata(signed.callData!);
  assert.equal(bytesToHex(encodePqCertificate(decoded.certificates[0]!)), certificate);
  assert.equal(bytesToHex(encodeMigraCalldata(decoded)), signed.callData);
});

test("pq-spend shows every decoded call before anything is signed", () => {
  const calls = [
    { to: payee, value: 10n ** 18n, minCallGas: 21000n, data: "0x" },
    { to: payee, value: 0n, minCallGas: 60000n, data: `0xa9059cbb${"00".repeat(64)}` },
  ] as const;
  const digest = pqspendDigest(account, root, 8453n, 7n, 1_800_000_000n, callsHash(calls));
  const out = runJson(["pq-spend", "--digest-only"], spendInput);
  assert.equal(out.digest, digest);
  assert.equal(out["chainId"], "8453");
  assert.equal(out["validUntil"], "1800000000");
  assert.equal(out["validUntilUtc"], "2027-01-15T08:00:00.000Z");
  assert.deepEqual(out["decodedCalls"], [
    { index: 0, to: payee, valueWei: "1000000000000000000", selector: "0x", dataLength: 0, minCallGas: 21000, data: "0x" },
    { index: 1, to: payee, valueWei: "0", selector: "0xa9059cbb", dataLength: 68, minCallGas: 60000, data: calls[1].data },
  ]);
  const human = run(["pq-spend", "--digest-only", "-"], spendInput);
  assert.equal(human.status, 0, human.stderr);
  assert.match(human.stdout, /^chainId 8453$/m);
  assert.match(human.stdout, /^validUntilUtc 2027-01-15T08:00:00\.000Z$/m);
  assert.match(human.stdout, new RegExp(`^call 0 to ${payee} value 1000000000000000000 wei selector 0x calldata 0 bytes`, "m"));
  assert.match(human.stdout, new RegExp(`^call 1 to ${payee} value 0 wei selector 0xa9059cbb calldata 68 bytes`, "m"));
});

test("the CLI reads a recovery request larger than the stdin pipe buffer", () => {
  const dataLength = 128 * 1024;
  const calls = [{ ...spendInput.calls[0]!, data: `0x${"00".repeat(dataLength)}` }];
  const out = runJson(["pq-spend", "--digest-only"], { ...spendInput, calls });
  assert.equal(out.status, "DIGEST_ONLY");
  assert.equal((out["decodedCalls"] as [{ dataLength: number }])[0].dataLength, dataLength);
});

test("named JSON input must be a single-link regular file and both input sources are bounded", { skip: !posix }, (t) => {
  const dir = tempDir(t);
  const file = join(dir, "request.json");
  const link = join(dir, "symlink");
  const hardlink = join(dir, "hardlink");
  const pipe = join(dir, "pipe");
  const base = ["pq-cert", "--digest-only", "--json"];
  const maxBytes = 64 * 1024 * 1024;
  assert.equal(spawnSync("mkfifo", [pipe]).status, 0);
  writeFileSync(file, JSON.stringify(certInput));
  assert.equal(run([...base, file]).stdout, run([...base, "-"], certInput).stdout);
  symlinkSync(file, link);
  linkSync(file, hardlink);
  for (const path of [dir, link, file, pipe]) {
    const result = run([...base, path]);
    assert.equal(result.status, 2);
    assert.match(JSON.parse(result.stdout).error, /regular file with a single link/);
  }
  rmSync(hardlink);
  assert.match(JSON.parse(run([...base, file], undefined, descriptorStat(file, "nlink", 2n)).stdout).error, /changed/);
  truncateSync(file, maxBytes + 1);
  const result = run([...base, file]);
  assert.equal(result.status, 2);
  assert.match(JSON.parse(result.stdout).error, /exceeds 64 MiB/);
  assert.match(runJson(["pq-cert", "--digest-only"], " ".repeat(maxBytes + 1), 2).error, /exceeds 64 MiB/);
});

test("pq-spend refuses malformed spends", () => {
  const args = ["pq-spend", "--digest-only"];
  const call = spendInput.calls[0]!;
  for (const field of ["account", "chainId", "opening", "nonce", "validUntil", "calls"]) {
    runJson(args, without(spendInput, field), 2);
  }
  for (const field of ["to", "value", "minCallGas", "data"]) {
    runJson(args, { ...spendInput, calls: [without(call, field)] }, 2);
  }
  for (const patch of [
    { chainId: "0" }, { validUntil: "0" }, { validUntil: "1099511627776" }, { nonce: "1099511627775" }, { deadline: "1" },
    { calls: [{ ...call, minCallGas: 0 }] }, { calls: [{ ...call, to: "0x02" }] }, { calls: [{ ...call, data: "0xABCD" }] },
    { calls: [{ ...call, value: "1.5" }] }, { calls: [{ ...call, extra: 1 }] },
  ]) {
    runJson(args, { ...spendInput, ...patch }, 2);
  }
  // One wei above the largest exact double: accepted as text, refused as a number.
  const wei = "9007199254740993";
  runJson(args, { ...spendInput, calls: [{ ...call, value: wei }] });
  const lossy = JSON.stringify({ ...spendInput, calls: [{ ...call, value: wei }] }).replace(`"${wei}"`, wei);
  assert.match(runJson(args, lossy, 2).error, /write it as a string/);
});

test("pq-spend signs, assembles and holds one spend per nonce in its own journal", (t) => {
  const dir = tempDir(t);
  const journal = join(dir, "spends.json");
  const input = { ...spendInput, indexA: 0, indexB: 1 };
  const keys = ["--sk-env-a", "TEST_SLOT_A", "--sk-env-b", "TEST_SLOT_B"];
  const full = runJson(["pq-spend", "--journal", journal, ...keys], input);
  assert.equal(full.status, "COMPLETE");
  assert.equal(full.journal, "reserved");
  assert.equal((full["decodedCalls"] as unknown[]).length, 2);
  const spend = decodePqSpendCalldata(full.callData!);
  assert.equal(spend.validUntil, 1_800_000_000n);
  assert.deepEqual(spend.opening, opening);
  assert.equal(bytesToHex(encodePqSpendCalldata(spend)), full.callData);
  assert.equal(pqspendDigest(account, root, 8453n, 7n, spend.validUntil, callsHash(spend.calls)), full.digest);
  assert.ok(verifyPqPair(full.digest, keyIds, spend.pair));

  const [low, high] = full.signatures as [Signature, Signature];
  assert.equal(low.pqSig, bytesToHex(encodePqSig(low)));
  const assembled = runJson(["pq-spend", "--journal", journal, "--sig-a", low.pqSig, "--sig-b", high.pqSig], input);
  assert.equal(assembled.journal, "existing");
  assert.equal(assembled.callData, full.callData);

  // Another spend at the same nonce of the same network is refused, and the journal is left as it was.
  const before = readFileSync(journal, "utf8");
  const conflict = runJson(["pq-spend", "--journal", journal, ...keys], { ...input, validUntil: "1800000001" }, 1);
  assert.equal(conflict.status, "EQUIVOCATION");
  const changedCalls = { ...input, chainId: 8453, nonce: "0x7", calls: input.calls.slice().reverse() };
  assert.equal(runJson(["pq-spend", "--journal", journal, ...keys], changedCalls, 1).status, "EQUIVOCATION");
  assert.equal(readFileSync(journal, "utf8"), before);
  assert.ok(!existsSync(`${journal}.lock`));

  // A journal of certificates, a damaged journal and a held lock all fail closed.
  const shared = join(dir, "journal.json");
  new FileJournalStore(shared).reserveOrVerify({ kind: "migra", account, pqRoot: root, payloadHash: root });
  assert.match(runJson(["pq-spend", "--journal", shared, ...keys], input, 2).error, /journal file of its own/);
  const damaged = join(dir, "damaged.json");
  writeFileSync(damaged, before.replace(":7", ":8"));
  assert.match(runJson(["pq-spend", "--journal", damaged, ...keys], input, 2).error, /not a valid PQ spend journal/);
  writeFileSync(`${journal}.lock`, "");
  assert.match(runJson(["pq-spend", "--journal", journal, ...keys], input, 2).error, /journal lock/);
});

test("pq-spend refuses noncanonical journals and reads only the checked regular file", (t) => {
  const dir = tempDir(t);
  const journal = join(dir, "spends.json");
  const args = ["pq-spend", "--journal", journal, "--sk-env-a", "TEST_SLOT_A"];
  const input = { ...spendInput, indexA: 0 };
  const digest = runJson(["pq-spend", "--digest-only"], input).digest;
  const body = { schema: "glaux-pq-spend-journal/v1", entries: [[`${account}:8453:7`, digest]] };
  const encode = (snapshot: typeof body) =>
    `${JSON.stringify({ ...snapshot, checksum: hashText(JSON.stringify(snapshot)) })}\n`;
  const before = encode(body);
  for (const invalid of [
    before.replace(/^\{/, '{"schema":"glaux-pq-spend-journal/v1",'),
    before.replace(/^\{/, '{"__proto__":{},'),
    encode({ ...body, entries: [...body.entries, ...body.entries] }),
    encode({ ...body, entries: [[`${account}:8453:07`, digest]] }),
    encode({ ...body, entries: [[`${account}:8453:7`, "0x00"]] }),
  ]) {
    writeFileSync(journal, invalid);
    assert.match(runJson(args, input, 2).error, /not a valid PQ spend journal/);
    assert.equal(readFileSync(journal, "utf8"), invalid);
    assert.ok(!existsSync(`${journal}.lock`));
  }
  writeFileSync(journal, before);
  const { ino } = lstatSync(journal, { bigint: true });
  assert.match(runJson(args, input, 2, descriptorStat(journal, "ino", ino + 1n)).error, /journal changed/);
  if (posix) {
    const link = join(dir, "link.json");
    symlinkSync(journal, link);
    assert.match(runJson(["pq-spend", "--journal", link, "--sk-env-a", "TEST_SLOT_A"], input, 2).error, /regular file/);
    assert.ok(lstatSync(link).isSymbolicLink());
  }
  assert.equal(readFileSync(journal, "utf8"), before);
  assert.ok(!existsSync(`${journal}.lock`));
  assert.equal(runJson(args, input).journal, "existing");
});

test("journal paths cannot alias special files or create a file through a trailing separator", { skip: !posix }, (t) => {
  const dir = tempDir(t);
  const file = join(dir, "journal");
  const link = join(dir, "symlink");
  const hardlink = join(dir, "hardlink");
  const pipe = join(dir, "pipe");
  const absent = join(dir, "absent");
  writeFileSync(file, "keep this content");
  symlinkSync(file, link);
  linkSync(file, hardlink);
  assert.equal(spawnSync("mkfifo", [pipe]).status, 0);
  for (const [args, input] of [
    [["pq-cert", "--sk-env", "TEST_SLOT_A"], certInput],
    [["pq-spend", "--sk-env-a", "TEST_SLOT_A"], { ...spendInput, indexA: 0 }],
  ] as const) {
    for (const path of [dir, link, hardlink, pipe]) {
      assert.match(runJson([...args, "--journal", path], input, 2).error, /regular file with a single link/);
    }
    assert.match(runJson([...args, "--journal", `${absent}/`], input, 2).error, /must name a file/);
    assert.ok(!existsSync(absent));
    assert.equal(readFileSync(file, "utf8"), "keep this content");
    assert.deepEqual(readdirSync(dir).sort(), ["hardlink", "journal", "pipe", "symlink"]);
  }
});

test("journal creation and retry work with a restrictive umask", { skip: !posix }, (t) => {
  const dir = realpathSync.native(tempDir(t));
  for (const [args, input] of [
    [["pq-cert", "--sk-env", "TEST_SLOT_A"], certInput],
    [["pq-spend", "--sk-env-a", "TEST_SLOT_A"], { ...spendInput, indexA: 0 }],
  ] as const) {
    const journal = join(dir, `${args[0]}.json`);
    const flags = [...args, "--journal", journal];
    // Apply the restrictive mask after the TypeScript loader has initialized.
    const mask = preload(`
      const lstat = fs.lstatSync;
      let applied = false;
      fs.lstatSync = (path, ...args) => {
        if (!applied && path === ${JSON.stringify(journal)}) {
          process.umask(0o777);
          applied = true;
        }
        return lstat(path, ...args);
      };
    `);
    assert.equal(runJson(flags, input, 0, mask).journal, "reserved");
    assert.equal(lstatSync(journal).mode & 0o777, 0o600);
    assert.equal(runJson(flags, input, 0, mask).journal, "existing");
  }
});

test("spend journal failures clean up temporary files and an identical retry syncs the published record", (t) => {
  const dir = tempDir(t);
  const journal = join(dir, "spend.json");
  const args = ["pq-spend", "--journal", journal, "--sk-env-a", "TEST_SLOT_A"];
  const input = { ...spendInput, indexA: 0 };
  const writeFault = preload(`
    const close = fs.closeSync;
    const sync = fs.fsyncSync;
    let failedFd;
    fs.fsyncSync = (fd) => {
      if (fs.fstatSync(fd).isDirectory()) return sync(fd);
      failedFd = fd;
      throw Object.assign(new Error("file sync failed"), { code: "EIO" });
    };
    fs.closeSync = (fd) => {
      close(fd);
      if (fd === failedFd) throw Object.assign(new Error("close failed"), { code: "EBADF" });
    };
  `);
  assert.match(runJson(args, input, 2, writeFault).error, /\(EIO\)/);
  assert.deepEqual(readdirSync(dir), []);

  const directoryFault = preload(`
    const sync = fs.fsyncSync;
    fs.fsyncSync = (fd) => {
      if (fs.fstatSync(fd).isDirectory()) throw Object.assign(new Error("directory sync failed"), { code: "EIO" });
      return sync(fd);
    };
  `);
  assert.match(runJson(args, input, 2, directoryFault).error, /\(EIO\)/);
  assert.deepEqual(readdirSync(dir), ["spend.json"]);
  assert.match(runJson(args, input, 2, directoryFault).error, /\(EIO\)/);
  assert.equal(runJson(args, input).journal, "existing");
});

test("publishing a new spend journal does not overwrite a file created during the reservation", (t) => {
  const dir = realpathSync.native(tempDir(t));
  const journal = join(dir, "spend.json");
  const otherContent = "a file created while preparing the journal";
  const concurrentFile = preload(`
    const link = fs.linkSync;
    fs.linkSync = (from, to) => {
      if (to === ${JSON.stringify(journal)}) {
        fs.writeFileSync(to, ${JSON.stringify(otherContent)}, { flag: "wx" });
      }
      link(from, to);
    };
  `);
  const out = runJson(["pq-spend", "--journal", journal, "--sk-env-a", "TEST_SLOT_A"],
    { ...spendInput, indexA: 0 }, 2, concurrentFile);
  assert.match(out.error, /\(EEXIST\)/);
  assert.equal(readFileSync(journal, "utf8"), otherContent);
  assert.deepEqual(readdirSync(dir), ["spend.json"]);
});
