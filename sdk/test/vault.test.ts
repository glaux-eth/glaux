// SPDX-License-Identifier: MIT

import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";
import { secp256k1 } from "@noble/curves/secp256k1";
import {
  type Address, type Eip1193Provider, type Hex, type SlhSigner, type VaultPersistence,
  ABI_MODULE, ABI_STATE, ANCHORED, UPGRADED, CodecError, TESTNET_CANDIDATE_MANIFESTS,
  checkModuleCode, planEoaSweep, serializeRecoveryDescriptor, uintToBytes, verifyAddressClaim,
  CommitmentError, Eip1193TypedDataSigner, EquivocationError, GlauxError, GlauxVault, InMemoryJournalStore,
  LocalSlhSigner, OP_REMOVE, Secp256k1Eip712Signer, Secp256k1RawSigner, TESTNET_CANDIDATE_K1_MANIFEST,
  ZERO_ADDRESS, ZERO_WORD, bytesToHex, checksumAddress, cloneRuntime, commitX, computePqBirthCommitment,
  configBallot, configDigest, create2Address, decodeBirthSegment, decodeGlauxEntryCalldata, deploymentInitHash,
  eip712SigningDigest, encodePqCertificate, encodeUpdateBlock, hexToBytes, journalPositionKey, keyId,
  parseRecoveryDescriptor, pqRoot, pqcertDigest, predictPqBirthAddress, slhKeygen, validateRecoveryDescriptor,
} from "../src/index.js";

const manifest = TESTNET_CANDIDATE_K1_MANIFEST;
const options = { chainId: 1n, manifest, allowNonCanonical: true };
const seed = new Uint8Array(32).fill(1);
const typed = new Secp256k1Eip712Signer(seed);
const account = typed.key;
const second = new Secp256k1RawSigner(new Uint8Array(32).fill(2));
const third = new Secp256k1RawSigner(new Uint8Array(32).fill(3));
const fourth = new Secp256k1RawSigner(new Uint8Array(32).fill(4));
const token: Address = `0x${"aa".repeat(20)}`;
const transfer = { token, amount: 10n };
const native = { maxFeePerGasWei: 3n };
const designator = (delegate: Address) => `0xef0100${delegate.slice(2)}`;
const quantity = (n: bigint) => `0x${n.toString(16)}`;

class Wallet implements Eip1193Provider {
  chain = "0x1";
  accounts: string[] = [checksumAddress(account)];
  grant = false;
  refuse = false;
  code = "0x";
  destination = "0x";
  tokenCode = "0xab";
  moduleCode = "0x6000";
  block = "0x2a";
  state = ZERO_WORD;
  reads: unknown[] = [];
  balance = 1_000_000n;
  extraGas = 0n;
  methods: string[] = [];
  async request({ method, params = [] }: Parameters<Eip1193Provider["request"]>[0]): Promise<unknown> {
    this.methods.push(method);
    switch (method) {
      case "eth_chainId": return this.chain;
      case "eth_accounts": return this.accounts;
      case "eth_requestAccounts": return this.accounts = this.grant ? [account] : [];
      case "eth_getBlockByNumber": return { number: this.block };
      case "eth_getCode":
        this.reads.push(params[1]);
        if (params[0] === second.key) return this.moduleCode;
        return params[0] === account ? this.code : params[0] === token ? this.tokenCode : this.destination;
      case "eth_call": {
        this.reads.push(params[1]);
        const { data } = params[0] as { data: Hex };
        if (data === ABI_STATE) return this.state;
        assert.equal(data, ABI_MODULE);
        return second.key.replace("0x", "0x" + "00".repeat(12)) +
          bytesToHex(uintToBytes(1, 32)).slice(2) + checkModuleCode("0x6000").slice(2);
      }
      case "eth_getBalance": return quantity(this.balance);
      case "eth_gasPrice": return "0x2";
      case "eth_estimateGas":
        return quantity(((params[0] as { to: string }).to === token ? 50_000n : 21_000n) + this.extraGas);
      case "eth_signTypedData_v4": {
        if (this.refuse) throw new Error("Wallet declined");
        assert.equal(params[0], checksumAddress(account));
        const { domain, primaryType, message } = JSON.parse(String(params[1]));
        assert.equal(primaryType, "GlauxBirth");
        const digest = eip712SigningDigest(domain.verifyingContract, {
          primaryType, message: { ...message, index: Number(message.index) },
        });
        const sig = secp256k1.sign(hexToBytes(digest), seed, { lowS: true, prehash: false });
        return bytesToHex(Uint8Array.from([...sig.toCompactRawBytes(), sig.recovery + 27]));
      }
      default: throw new Error("Unexpected RPC " + method);
    }
  }
}

class Storage implements VaultPersistence {
  text: string | undefined;
  save(_address: Address, text: string) { this.text = text; }
  load() { return this.text; }
}

const policy = { mode: "classical", seats: [typed, second, third] } as const;

async function fixture(persistence: VaultPersistence = new Storage()) {
  const provider = new Wallet();
  const vault = await GlauxVault.connect({ ...options, provider, persistence });
  const prepared = await vault.prepare(policy);
  return { vault, provider, prepared };
}

async function ready(storage = new Storage()) {
  const ctx = await fixture(storage);
  await ctx.vault.verify(ctx.prepared);
  await ctx.vault.persist(ctx.prepared);
  ctx.provider.methods.length = 0;
  return { ...ctx, storage };
}

test("connect requests a wallet only when needed and prepares a readable kind 4 birth", async () => {
  const provider = new Wallet();
  provider.accounts = [];
  provider.grant = true;
  const vault = await GlauxVault.connect({ ...options, provider, account });
  assert.equal(vault.chainId, 1n);
  assert.equal(vault.walletAddress, account);
  assert.ok(vault.signer instanceof Eip1193TypedDataSigner);
  assert.equal(vault.signer.kind, 4);
  const prepared = await vault.prepare({ mode: "classical", seats: [vault.signer, second, third] });
  assert.equal(prepared.pqStatus, "classical-only");
  assert.equal(prepared.address, create2Address(prepared.commitment, deploymentInitHash(manifest)));
  assert.equal(validateRecoveryDescriptor(prepared.descriptor).pqRoot, ZERO_WORD);
  assert.deepEqual(provider.methods.filter(m => /sign|requestAccounts/.test(m)), ["eth_requestAccounts", "eth_signTypedData_v4"]);
  provider.refuse = true;
  await assert.rejects(vault.prepare(policy), /did not sign/);
  assert.ok(!provider.methods.some(m => m === "eth_sign" || m === "personal_sign"));
});

test("wrong chain fails before prompting, missing, zero and nonactive accounts fail closed", async () => {
  const provider = new Wallet();
  provider.accounts = [];
  await assert.rejects(GlauxVault.connect({ ...options, provider, chainId: 2 }), /chainId/);
  assert.deepEqual(provider.methods, ["eth_chainId"]);
  await assert.rejects(GlauxVault.connect({ ...options, provider }), /No active/);
  provider.accounts = [ZERO_ADDRESS];
  await assert.rejects(GlauxVault.connect({ ...options, provider }), /zero/);
  provider.accounts = [second.key, account];
  await assert.rejects(GlauxVault.connect({ ...options, provider, account }), /account/);
});

test("explicit RPC mode checks signer identity and never requests wallet accounts", async () => {
  const rpc = new Wallet();
  for (const signer of [second, new Secp256k1Eip712Signer(new Uint8Array(32).fill(3))]) {
    await assert.rejects(GlauxVault.connect({ ...options, rpc, account, signer }), /kind 4/);
  }
  const vault = await GlauxVault.connect({ ...options, rpc, account, signer: typed });
  const prepared = await vault.prepare(policy);
  await vault.verify(prepared);
  await assert.rejects(vault.persist(prepared), /durable/);
  assert.ok(!rpc.methods.includes("eth_accounts"));
});

test("invalid seat count, missing wallet and repeated material across kinds fail before prompting", async () => {
  const provider = new Wallet();
  const vault = await GlauxVault.connect({ ...options, provider });
  for (const seats of [[typed, second], [second, third, fourth], [typed, second, second],
    [typed, new Secp256k1RawSigner(seed), third], [typed, second, third, fourth, second]]) {
    await assert.rejects(vault.prepare({ mode: "classical", seats }), CommitmentError);
  }
  assert.ok(!provider.methods.includes("eth_signTypedData_v4"));
});

test("PQ authority requires two distinct, correctly derived nonzero fingerprints and valid proofs", async () => {
  const provider = new Wallet();
  const vault = await GlauxVault.connect({ ...options, provider });
  const fake = (pk: Hex): SlhSigner => ({ pk, keyId: keyId(pk), async signDigest() { return ZERO_WORD; } });
  const one = fake(bytesToHex(seed));
  const two = fake(bytesToHex(new Uint8Array(32).fill(2)));
  for (const pqSigners of [[], [one], [one, one], [one, fake(ZERO_WORD)], [one, { ...two, keyId: one.keyId }]]) {
    await assert.rejects(vault.prepare({ ...policy, requirePqAuthority: true, pqSigners }), CommitmentError);
    await assert.rejects(vault.prepare({ mode: "pq", sourceAccount: account, pqSigners }), CommitmentError);
  }
  await assert.rejects(vault.prepare({ ...policy, pqSigners: [one] }), CommitmentError);
  await assert.rejects(vault.prepare({ mode: "pq", sourceAccount: second.key, pqSigners: [one, two] }), /funding/);
  assert.ok(!provider.methods.includes("eth_signTypedData_v4"));
  await assert.rejects(vault.prepare({ mode: "pq", sourceAccount: account, pqSigners: [one, two] }), GlauxError);
});

test("historical implementations refuse native PQ before signing and pin the classical descriptor version", async () => {
  let signatures = 0;
  const pqSigners = [5, 6].map(i => {
    const pk = bytesToHex(new Uint8Array(32).fill(i));
    return { pk, keyId: keyId(pk), async signDigest() { signatures++; return ZERO_WORD; } };
  });
  for (const version of ["0.4.0", "0.5.0"] as const) {
    const historical = TESTNET_CANDIDATE_MANIFESTS[version];
    const provider = new Wallet();
    const vault = await GlauxVault.connect({ ...options, manifest: historical, provider });
    await assert.rejects(vault.prepare({ mode: "pq", sourceAccount: account, pqSigners }), /does not support native PQ/);
    assert.equal(signatures, 0);
    assert.ok(!provider.methods.some(m => /sign/.test(m)));
    const classical = await vault.prepare(policy);
    assert.equal(classical.descriptor.protocol_version, version);
    assert.throws(() => validateRecoveryDescriptor({ ...classical.descriptor, protocol_version: "0.6.0" }), /protocol_version/);
  }
});

test("signed reserve and native PQ birth commit the same two independent keys in different modes", async () => {
  const pqSigners = [5, 6].map(i => new LocalSlhSigner(slhKeygen(new Uint8Array(48).fill(i)).sk, { deterministic: true }));
  const provider = new Wallet();
  const vault = await GlauxVault.connect({ ...options, provider, persistence: new Storage() });
  const reserve = await vault.prepare({ ...policy, requirePqAuthority: true, pqSigners });
  assert.equal(reserve.pqStatus, "pq-reserve");
  const keyIds = [...pqSigners.map(s => s.keyId), ZERO_WORD, ZERO_WORD];
  assert.equal(validateRecoveryDescriptor(reserve.descriptor).pqRoot, pqRoot(1, keyIds));
  assert.equal(decodeBirthSegment(reserve.birthRecord.segment_bytes).opening.n, 3);
  await vault.verify(reserve);
  provider.methods.length = 0;
  const active = await vault.prepare({ mode: "pq", sourceAccount: account, pqSigners });
  assert.equal(active.pqStatus, "pq-active");
  const { opening } = decodeBirthSegment(active.birthRecord.segment_bytes);
  assert.ok("initialModule" in opening);
  assert.equal(opening.n, 0);
  assert.equal(active.commitment, computePqBirthCommitment(opening));
  assert.equal(active.address, predictPqBirthAddress(opening, deploymentInitHash(manifest)));
  await vault.verify(active);
  await vault.persist(active);
  assert.equal((await vault.planSweep({})).pqFingerprints, 2);
  assert.ok(!provider.methods.includes("eth_signTypedData_v4"));

  // Rebinding these bytes to an older family must fail even with signature checks disabled.
  for (const version of ["0.4.0", "0.5.0"] as const) {
    const historical = TESTNET_CANDIDATE_MANIFESTS[version];
    const initHash = deploymentInitHash(historical);
    const targetClone = create2Address(active.commitment, initHash);
    const birth = decodeBirthSegment(active.birthRecord.segment_bytes);
    const refusal = /does not support native PQ/;
    const persistence = new Storage();
    const old = await GlauxVault.connect({ ...options, manifest: historical, provider, persistence });
    const { deployment } = (await old.prepare(policy)).descriptor;
    const descriptor = { ...active.descriptor, account: targetClone, deployment, protocol_version: version };
    assert.throws(() => validateRecoveryDescriptor(descriptor, { verifySignatures: false }), refusal);
    assert.throws(() => validateRecoveryDescriptor({ ...descriptor, protocol_version: "0.6.0" }), refusal);
    persistence.text = serializeRecoveryDescriptor(descriptor);
    provider.methods.length = 0;
    await assert.rejects(old.restore(targetClone), refusal);
    await assert.rejects(old.planSweep({ native }), /Verify and persist/);
    assert.throws(() => verifyAddressClaim(descriptor, { manifest: historical, allowNonCanonical: true, proofs: "none" }), refusal);
    assert.throws(() => verifyAddressClaim(active.birthRecord.segment_bytes, { initHash }), refusal);
    await assert.rejects(planEoaSweep({
      eoa: account, targetClone, birth, initHash, birthConfirmedPersisted: true, nativeValueWei: 1n, provider,
    }), refusal);
    assert.deepEqual(provider.methods, []);
  }
});

test("verify refuses substituted values, invalidates prior plans and checks the full clone runtime", async () => {
  const { vault, provider, prepared } = await ready();
  const plan = await vault.planSweep({});
  assert.ok(Object.isFrozen(prepared.descriptor.birth));
  await assert.rejects(vault.verify({ ...prepared, address: second.key }), CommitmentError);
  await assert.rejects(vault.verify({ ...prepared, commitment: ZERO_WORD }), CommitmentError);
  await assert.rejects(vault.confirmSweep(plan), CommitmentError);
  await assert.rejects(vault.planSweep({}), CommitmentError);
  provider.destination = designator(second.key);
  await assert.rejects(vault.verify(prepared), /clone runtime/);
  provider.destination = bytesToHex(cloneRuntime(second.key));
  await assert.rejects(vault.verify(prepared), /clone runtime/);
  provider.destination = bytesToHex(cloneRuntime(manifest.addresses.I));
  await vault.verify(prepared);
  assert.equal(vault.birthPersisted, false);
});

test("no plan before verification and durable readback, or after loss of the stored birth", async () => {
  const storage = new Storage();
  const { vault, prepared } = await fixture(storage);
  await assert.rejects(vault.persist(prepared), /Verify/);
  await assert.rejects(vault.planSweep({}), CommitmentError);
  await vault.verify(prepared);
  await assert.rejects(vault.planSweep({}), CommitmentError);
  await assert.rejects(vault.planFanout({ targets: [] }), CommitmentError);
  await vault.persist(prepared);
  assert.equal(vault.birthPersisted, true);
  assert.deepEqual(parseRecoveryDescriptor(storage.text!), prepared.descriptor);
  storage.text = undefined;
  await assert.rejects(vault.planSweep({}), /Stored descriptor/);
  assert.equal(vault.birthPersisted, false);
});

test("a failed, discarded or conflicting write never counts as persistence", async () => {
  for (const storage of [
    { save() { throw new Error("storage full"); }, load() { return undefined; } },
    { save() {}, load() { return undefined; } },
    { save() {}, load() { return "other"; } },
  ]) {
    const { vault, prepared } = await fixture(storage);
    await vault.verify(prepared);
    await assert.rejects(vault.persist(prepared), /storage full|persistence|overwrite/);
    assert.equal(vault.birthPersisted, false);
    await assert.rejects(vault.planSweep({}), CommitmentError);
  }
});

test("a localStorage-style store returning null on a miss persists on first use", async () => {
  class NullStorage implements VaultPersistence {
    text: string | null = null;
    save(_address: Address, text: string) { this.text = text; }
    load() { return this.text; }
  }
  const storage = new NullStorage();
  const { vault, prepared } = await fixture(storage);
  await vault.verify(prepared);
  await vault.persist(prepared);
  assert.equal(vault.birthPersisted, true);
  assert.deepEqual(parseRecoveryDescriptor(storage.text!), prepared.descriptor);
});

test("plain EOA sweeps are immutable unsigned transactions bound to this connection", async () => {
  const { vault, prepared, provider } = await ready();
  const plan = await vault.planSweep({ erc20Transfers: [transfer] });
  assert.deepEqual(plan.source, { kind: "eoa", warnings: [] });
  assert.equal(plan.gasReserveWei, 0n);
  assert.equal(plan.transactions[0]!.from, account);
  assert.equal(plan.transactions[0]!.to, token);
  assert.ok(plan.transactions[0]!.data.includes(prepared.address.slice(2)));
  assert.ok(Object.isFrozen(plan.transactions[0]));
  await assert.rejects(vault.confirmSweep({ ...plan, transactions: [] }), CommitmentError);
  await vault.confirmSweep(plan);
  assert.ok(!provider.methods.some(m => /sign|send/i.test(m)));
  provider.code = designator(second.key);
  await assert.rejects(vault.confirmSweep(plan), /delegate changed/);
});

test("token-only confirmation pins fresh clone, module and token reads and invalidates unsafe plans", async () => {
  const { vault, provider } = await ready();
  provider.destination = bytesToHex(cloneRuntime(manifest.addresses.I));
  provider.state = bytesToHex(uintToBytes(ANCHORED, 32));
  const params = { erc20Transfers: [transfer] };
  const plan = await vault.planSweep(params);
  provider.block = "0x2b";
  provider.reads = [];
  await vault.confirmSweep(plan);
  assert.deepEqual(provider.reads, Array(6).fill(provider.block));

  for (const [field, value, reason] of [
    ["state", bytesToHex(uintToBytes(ANCHORED | UPGRADED, 32)), /state of params.targetClone/],
    ["destination", "0x6000", /not the clone/],
    ["moduleCode", "0x6001", /runtime code hash/],
    ["moduleCode", designator(third.key), /delegation/],
    ["moduleCode", `0xef0101${third.key.slice(2)}`, /delegation/],
    ["tokenCode", designator(third.key), /delegation/],
    ["tokenCode", `0xef0101${third.key.slice(2)}`, /delegation/],
    ["tokenCode", "0x", /no code/],
  ] as const) {
    const next = await vault.planSweep(params);
    const original = provider[field];
    Object.assign(provider, { [field]: value });
    await assert.rejects(vault.confirmSweep(next), reason);
    Object.assign(provider, { [field]: original });
    await assert.rejects(vault.confirmSweep(next), /invalidated/);
  }
});

test("delegated sources keep their warning and a delegate switch permanently invalidates the plan", async () => {
  const { vault, provider } = await ready();
  provider.code = designator(second.key);
  const plan = await vault.planSweep({ erc20Transfers: [transfer] });
  assert.deepEqual(plan.source, { kind: "eip7702", delegate: second.key, warnings: ["DELEGATED_SOURCE"] });
  await vault.confirmSweep(plan);
  provider.code = designator(third.key);
  await assert.rejects(vault.confirmSweep(plan), /delegate changed/);
  assert.notEqual((await vault.planSweep({})).sourceFingerprint, plan.sourceFingerprint);
  provider.code = designator(second.key);
  await assert.rejects(vault.confirmSweep(plan), /invalidated/);
  assert.ok(!provider.methods.some(m => /sign|send/i.test(m)));
});

test("contract code, truncated, oversized and zero delegation designators fail closed", async () => {
  const { vault, provider } = await ready();
  for (const code of ["0x6000", "0xef01", "0xef0100", designator(second.key) + "00", designator(ZERO_ADDRESS)]) {
    provider.code = code;
    await assert.rejects(vault.planSweep({}), CommitmentError);
  }
});

test("a retired ECDSA root blocks both planning and signing confirmation", async () => {
  const { vault, provider, prepared } = await ready();
  const plan = await vault.planSweep({ erc20Transfers: [transfer] });
  const retired = `0xef0101${second.key.slice(2)}`;
  provider.code = retired;
  const refusal = /retired ECDSA authority \(0xef0101\).*retired key cannot sign a legacy EOA sweep/;
  const params = {
    eoa: account, targetClone: prepared.address, birth: decodeBirthSegment(prepared.birthRecord.segment_bytes),
    impl: manifest.addresses.I, birthConfirmedPersisted: true, provider, nativeValueWei: 1n,
  } as const;
  await assert.rejects(planEoaSweep(params), refusal);
  await assert.rejects(vault.planSweep({ native }), refusal);
  await assert.rejects(vault.confirmSweep(plan), refusal);
  for (const malformed of ["0xef0101", retired.slice(0, -2), `${retired}00`]) {
    provider.code = malformed;
    await assert.rejects(planEoaSweep(params), /malformed EIP-7851 delegation designator/);
  }
  provider.code = "0x";
  await assert.rejects(vault.confirmSweep(plan), /invalidated/);
  assert.ok(!provider.methods.some(m => /sign|send/i.test(m)));
});

test("chain and first account are checked at planning and confirmation without fresh permission prompts", async () => {
  const { vault, provider } = await ready();
  for (const change of [() => { provider.chain = "0x2"; }, () => { provider.accounts = [third.key, account]; },
    () => { provider.accounts = []; }]) {
    const plan = await vault.planSweep({ erc20Transfers: [transfer] });
    change();
    await assert.rejects(vault.planSweep({}), GlauxError);
    await assert.rejects(vault.confirmSweep(plan), GlauxError);
    provider.chain = "0x1";
    provider.accounts = [account];
  }
  assert.ok(!provider.methods.includes("eth_requestAccounts"));
});

test("native sweep options reject invalid objects, misspelled fees and invalid reserves", async () => {
  const { vault } = await ready();
  for (const invalid of [null, [], { ...native, extraReserve: 1n }, { ...native, extraReserveWei: null },
    { ...native, extraReserveWei: -1n }, { ...native, extraReserveWei: 1n << 256n }]) {
    await assert.rejects(vault.planSweep({ native: invalid as never }), CodecError);
  }
});

test("a rollup fee buffer is reserved once across confirmation, resume and replanning", async () => {
  const { vault, provider } = await ready();
  const extraReserveWei = 12_345n;
  const params = { erc20Transfers: [transfer], native: { ...native, extraReserveWei } };
  const plan = await vault.planSweep(params);
  const reserve = 71_000n * 3n + extraReserveWei;
  assert.equal(plan.gasReserveWei, reserve);
  assert.equal(plan.extraReserveWei, extraReserveWei);
  assert.equal(plan.transactions[1]!.value, provider.balance - reserve);
  await vault.confirmSweep(plan);
  const completed = [plan.stepIds[0]!];
  const pending = vault.resume({ plan, completed });
  provider.balance -= 50_000n * 3n;
  assert.equal(pending.gasReserveWei, 21_000n * 3n + extraReserveWei);
  await vault.confirmSweep(pending);
  const rebuilt = await vault.planSweep({ ...params, completed });
  assert.equal(rebuilt.gasReserveWei, pending.gasReserveWei);
  assert.deepEqual(rebuilt.transactions, pending.transactions);
  provider.balance--;
  await assert.rejects(vault.confirmSweep(pending), /gas reserve/);
  assert.equal(vault.resume({ plan: rebuilt, completed: rebuilt.stepIds }).gasReserveWei, 0n);
  provider.balance = reserve;
  await assert.rejects(vault.planSweep(params), /gas reserve/);
});

test("gas for all transactions is reserved before the last native transfer and checked again", async () => {
  const { vault, provider, prepared } = await ready();
  const params = { native, erc20Transfers: [transfer] };
  const plan = await vault.planSweep(params);
  const reserve = (50_000n + 21_000n) * 3n;
  assert.equal(plan.gasReserveWei, reserve);
  assert.deepEqual(plan.transactions[1], { from: account, to: prepared.address, data: "0x", value: provider.balance - reserve });
  await vault.confirmSweep(plan);
  provider.balance -= 1n;
  await assert.rejects(vault.confirmSweep(plan), /gas reserve/);
  for (const balance of [reserve, reserve - 1n]) {
    provider.balance = balance;
    await assert.rejects(vault.planSweep(params), /gas reserve/);
  }
  await assert.rejects(vault.planSweep({ native: { maxFeePerGasWei: 1n } }), /fee cap/);
});

test("restore and resume distinguish identical transfers by position without signing a second birth", async () => {
  const { vault, provider, storage, prepared } = await ready();
  const params = { erc20Transfers: [transfer, transfer], native };
  const original = await vault.planSweep(params);
  assert.notEqual(original.stepIds[0], original.stepIds[1]);
  const completed = [original.stepIds[0]!];
  const next = await GlauxVault.connect({ ...options, provider, persistence: storage });
  const restored = await next.restore(prepared.address);
  assert.deepEqual(restored, prepared);
  provider.balance -= 100_000n;
  const plan = await next.planSweep(params);
  assert.throws(() => next.resume({ plan, completed: [ZERO_WORD] }), /Receipt/);
  const pending = next.resume({ plan, completed });
  assert.deepEqual(pending.transactions, plan.transactions.slice(1));
  assert.deepEqual(pending.stepIds, plan.stepIds.slice(1));
  await next.confirmSweep(pending);
  await assert.rejects(next.confirmSweep(plan), /invalidated/);
  assert.ok(!provider.methods.some(m => /sign|send/i.test(m)));
});

test("replanning with completed receipts estimates only pending gas and binds receipts to the source", async () => {
  const { vault, provider } = await ready();
  const params = { erc20Transfers: [transfer], native };
  const plan = await vault.planSweep(params);
  const completed = [plan.stepIds[0]!];
  provider.methods.length = 0;
  provider.balance = 100_000n;
  const pending = await vault.planSweep({ ...params, completed });
  assert.equal(provider.methods.filter(m => m === "eth_estimateGas").length, 1);
  assert.equal(pending.gasReserveWei, 63_000n);
  assert.equal(pending.transactions[0]!.value, 37_000n);
  assert.deepEqual(pending.stepIds, plan.stepIds.slice(1));
  assert.deepEqual((await vault.planSweep({ ...params, completed: plan.stepIds })).transactions, []);
  provider.code = designator(second.key);
  await assert.rejects(vault.planSweep({ ...params, completed }), /Receipt/);
});

test("sweep plans bind per-transaction gas limits and the fee cap, and a higher live estimate invalidates them", async () => {
  const { vault, provider } = await ready();
  const plan = await vault.planSweep({ erc20Transfers: [transfer], native });
  assert.equal(plan.maxFeePerGasWei, native.maxFeePerGasWei);
  assert.deepEqual(plan.gasLimits, [50_000n, 21_000n]);
  assert.equal(plan.gasReserveWei, (50_000n + 21_000n) * 3n);
  const tokens = await vault.planSweep({ erc20Transfers: [transfer] });
  assert.equal(tokens.maxFeePerGasWei, 0n);
  assert.deepEqual(tokens.gasLimits, []);
  const pending = vault.resume({ plan, completed: [plan.stepIds[0]!] });
  assert.deepEqual(pending.gasLimits, [21_000n]);
  assert.equal(pending.gasReserveWei, 21_000n * 3n);
  assert.equal(pending.maxFeePerGasWei, native.maxFeePerGasWei);
  assert.deepEqual(pending.transactions, plan.transactions.slice(1));
  await vault.confirmSweep(pending);
  provider.extraGas = 1n;
  await assert.rejects(vault.confirmSweep(pending), /planned limit/);
  provider.extraGas = 0n;
  await assert.rejects(vault.confirmSweep(pending), /invalidated/);
  await assert.rejects(vault.planSweep({ native: { maxFeePerGasWei: 0n } }), /fee cap/);
  assert.ok(!provider.methods.some(m => /sign|send/i.test(m)));
});

const empty = { chainId: 1n, anchored: false, modePq: false, updateNonce: 0, pqEpoch: 0 };

test("fanout preserves divergence checks, isolates chains and skips completed targets", async () => {
  const { vault, prepared } = await ready();
  const targets = [empty, { ...empty, chainId: 2n }, { ...empty, chainId: 3n, anchored: true, commitmentHigh: ZERO_WORD }];
  const plan = await vault.planFanout({ targets });
  assert.deepEqual(plan.targets.map(t => t.status), ["catch_up", "catch_up", "diverged"]);
  assert.deepEqual(plan.targets[2]!.actions, []);
  assert.equal(plan.commitment, prepared.commitment);
  const action = plan.targets[0]!.actions[0]!;
  assert.equal(action.to, prepared.descriptor.deployment.entry);
  assert.deepEqual(decodeGlauxEntryCalldata(action.calldata), {
    c: prepared.commitment, birth: decodeBirthSegment(prepared.birthRecord.segment_bytes), accountCallData: "0x",
  });
  const pending = vault.resume({ plan, completed: [plan.stepIds[0]!] });
  assert.deepEqual(pending.targets, plan.targets.slice(1));
  await assert.rejects(vault.planFanout({ targets: [empty, empty] }), /Duplicate/);
  const descriptor = { ...prepared.descriptor, account: second.key };
  await assert.rejects(vault.planFanout({ targets, descriptor }), CommitmentError);
});

test("fanout binds signed configuration updates to the journal and rejects a conflicting history", async () => {
  const journal = new InMemoryJournalStore();
  const vault = await GlauxVault.connect({ ...options, provider: new Wallet(), journal, persistence: new Storage() });
  const prepared = await vault.prepare({ ...policy, seats: [second, third, typed, fourth] });
  await vault.verify(prepared);
  await vault.persist(prepared);
  const { opening, curveProofs } = decodeBirthSegment(prepared.birthRecord.segment_bytes);
  const targets = [{ ...empty, anchored: true }];
  async function branch(newSalt: Hex) {
    const ballot = configBallot(prepared.address, 1, OP_REMOVE, 3, ZERO_WORD, newSalt);
    const block = encodeUpdateBlock({
      op: OP_REMOVE, index: 3, pqRoot: ZERO_WORD, oldSalt: ZERO_WORD, newSalt,
      opening: { n: 4, slotHashes: opening.slotHashes, i0: 0, i1: 1, x: commitX(ZERO_WORD, ZERO_WORD),
        key0: curveProofs[0]!.key, key1: curveProofs[1]!.key },
      sig0: await second.signVote(ballot, 0, second.slotHash),
      sig1: await third.signVote(ballot, 1, third.slotHash),
    });
    return vault.planFanout({ targets, descriptor: { ...prepared.descriptor, updates: [
      { update_nonce: 1, op: "REMOVE", block_bytes: bytesToHex(block), published_on: [] },
    ] } });
  }
  const salt = bytesToHex(seed);
  assert.equal((await branch(salt)).targets[0]!.actions[0]!.kind, "config");
  // Replanning the same signed update is idempotent.
  assert.equal((await branch(salt)).targets[0]!.actions[0]!.kind, "config");
  const payloadHash = configDigest(prepared.address, 1, OP_REMOVE, 3, ZERO_WORD, salt);
  const { key } = journalPositionKey({ kind: "update", account: prepared.address, updateNonce: 1, payloadHash });
  assert.equal(journal.get(key), payloadHash);
  await assert.rejects(branch(bytesToHex(new Uint8Array(32).fill(2))), EquivocationError);
});

test("fanout binds signed PQ certificates to the journal and rejects a conflicting reserve change", async () => {
  const journal = new InMemoryJournalStore();
  const vault = await GlauxVault.connect({ ...options, provider: new Wallet(), journal, persistence: new Storage() });
  const reserve = [5, 6].map(i => new LocalSlhSigner(slhKeygen(new Uint8Array(48).fill(i)).sk, { deterministic: true }));
  const prepared = await vault.prepare({ mode: "pq", sourceAccount: account, pqSigners: reserve });
  await vault.verify(prepared);
  await vault.persist(prepared);
  const ids = [reserve[0]!.keyId, reserve[1]!.keyId, ZERO_WORD, ZERO_WORD];
  const oldPqRoot = pqRoot(1, ids);
  const targets = [empty];
  async function change(keyIds: Hex[]) {
    const digest = pqcertDigest(prepared.address, oldPqRoot, pqRoot(2, keyIds));
    const certificate = { opening: { pqEpoch: 1, keyIds: ids }, newKeyIds: keyIds, proofs: [],
      pair: { a: await reserve[0]!.signPqLeg(0, digest), b: await reserve[1]!.signPqLeg(1, digest) } };
    return vault.planFanout({ targets, descriptor: { ...prepared.descriptor, pq_changes: [
      { pq_epoch: 2, after_update_nonce: 0, key_ids: keyIds, certificate: bytesToHex(encodePqCertificate(certificate)) },
    ] } });
  }
  const kinds = ["initialize", "pq_cert"];
  assert.deepEqual((await change(ids)).targets[0]!.actions.map(a => a.kind), kinds);
  assert.deepEqual((await change(ids)).targets[0]!.actions.map(a => a.kind), kinds);
  const payloadHash = pqcertDigest(prepared.address, oldPqRoot, pqRoot(2, ids));
  const { key } = journalPositionKey({ kind: "pqCert", account: prepared.address, oldPqRoot, payloadHash });
  assert.equal(journal.get(key), payloadHash);
  await assert.rejects(change([ids[1]!, ids[0]!, ZERO_WORD, ZERO_WORD]), EquivocationError);
});

test("vault entry point has no Node imports", () => {
  assert.doesNotMatch(readFileSync(new URL("../src/vault.ts", import.meta.url), "utf8"), /node:/);
});
