// SPDX-License-Identifier: MIT

/** Unit tests for `sdk/src/viem`: the smart account over a simulated chain and the bundler client over a fake fetch. */

import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { describe, it } from "node:test";

import {
  type Hex,
  ABI_STATE,
  ANCHORED,
  CF_LEN_MAX,
  CodecError,
  CommitmentError,
  ENTRYPOINT,
  GlauxError,
  LOW64,
  MODE_PQ,
  NonCanonicalManifestError,
  ROTATED,
  SignerError,
  TESTNET_CANDIDATE_K1_MANIFEST,
  TESTNET_CANDIDATE_K2_MANIFEST,
  WebAuthnP256Signer,
  ZERO_ADDRESS,
  ZERO_WORD,
  buildCurveOpening,
  buildUserOperation,
  bytesToHex,
  cloneRuntime,
  computeUserOpHash,
  curveOpeningCommitment,
  decodeBirthSegment,
  decodeExecute4337Calldata,
  decodeUserOpSignature,
  deploymentInitHash,
  encodeUserOpForBundlerRpc,
  initHash,
  isGlauxErrorLike,
  loadDeploymentManifest,
  signErc1271Message,
  signUserOperation,
  uintToBytes,
  unwrapErc6492Signature,
} from "../src/index.js";
import {
  type GlauxBundlerClientOptions,
  type GlauxBundlerErrorKind,
  type GlauxFetch,
  type GlauxViemUserOperation,
  type ToGlauxViemSmartAccountOptions,
  GlauxBundlerError,
  createGlauxBundlerClient,
  toGlauxViemSmartAccount,
} from "../src/viem/index.js";
import { classicalBirth } from "./fixtures/classical-birth.js";

const CHAIN_ID = 84532;
const VALID_UNTIL = 2_000_000_000;
const TARGET: Hex = "0x4444444444444444444444444444444444444444";
const { I: IMPL, Entry: ENTRY } = loadDeploymentManifest(TESTNET_CANDIDATE_K1_MANIFEST, {
  allowNonCanonical: true,
}).addresses;

const fixture = await classicalBirth(initHash(IMPL));
const [signer0, signer1, signer2] = fixture.signers as [
  (typeof fixture.signers)[number], (typeof fixture.signers)[number], (typeof fixture.signers)[number],
];
const birth = decodeBirthSegment(fixture.birthSegment);
const opening = buildCurveOpening(
  { n: 3, slotHashes: fixture.slotHashes, pqRoot: ZERO_WORD, salt: ZERO_WORD },
  0, { kind: signer0.kind, key: signer0.key },
  1, { kind: signer1.kind, key: signer1.key },
);

// ---------------------------------------------------------------------------------------------------------------
// The smart account.
// ---------------------------------------------------------------------------------------------------------------

const word = (value: bigint): Hex => bytesToHex(uintToBytes(value, 32));
const stateWord = (flags = ANCHORED | ROTATED, updateNonce = 0n): Hex =>
  word((BigInt(fixture.commitment) & ~LOW64) | flags | (updateNonce << 40n));

interface ChainState {
  readonly chainId?: string;
  readonly code?: Hex;
  readonly state?: Hex;
  readonly nonce?: bigint;
}

const UNDEPLOYED: ChainState = {};
const UNINITIALIZED: ChainState = { code: bytesToHex(cloneRuntime(IMPL)), state: ZERO_WORD };
const INITIALIZED: ChainState = { code: bytesToHex(cloneRuntime(IMPL)), state: stateWord() };

/** A client of a chain with one account. A call to any other address needs 30,000 gas. */
function chainClient(chain: ChainState) {
  return {
    async request({ method, params }: { readonly method: string; readonly params?: readonly unknown[] }) {
      switch (method) {
        case "eth_chainId":
          return chain.chainId ?? `0x${CHAIN_ID.toString(16)}`;
        case "eth_getBlockByNumber":
          return { number: "0x10" };
        case "eth_getCode":
          return chain.code ?? "0x";
        case "eth_estimateGas":
          return "0x7530";
        case "eth_call": {
          const [call] = params as readonly [{ to: Hex; data?: Hex; gas?: string }];
          if (call.to === fixture.account && call.data === ABI_STATE) {
            return chain.state;
          }
          if (call.to === ENTRYPOINT) {
            const key = BigInt(`0x${(call.data as string).slice(-64)}`);
            return word((key << 64n) | (chain.nonce ?? 0n));
          }
          if (call.gas !== undefined && BigInt(call.gas) < 30_000n) {
            throw new Error("out of gas");
          }
          return "0x";
        }
        default:
          throw new Error(`unexpected RPC method ${method}`);
      }
    },
  };
}

function open(chain: ChainState, options: Partial<ToGlauxViemSmartAccountOptions> = {}) {
  return toGlauxViemSmartAccount({
    client: chainClient(chain),
    address: fixture.account,
    chainId: CHAIN_ID,
    opening,
    signer0,
    signer1,
    impl: IMPL,
    validUntil: () => VALID_UNTIL,
    ...options,
  });
}

const GAS = {
  callGasLimit: 200_000n,
  verificationGasLimit: 1_000_000n,
  preVerificationGas: 60_000n,
  maxFeePerGas: 20n,
  maxPriorityFeePerGas: 2n,
} as const;
const CALLS = [{ to: TARGET, value: 5n, data: "0xabcd", minCallGas: 50_000 }] as const;

async function prepare(account: Awaited<ReturnType<typeof open>>): Promise<GlauxViemUserOperation> {
  return {
    sender: account.address,
    nonce: await account.getNonce(),
    ...(await account.getFactoryArgs()),
    callData: await account.encodeCalls(CALLS),
    ...GAS,
  };
}

describe("toGlauxViemSmartAccount", () => {
  it("has the members of a viem smart account for EntryPoint v0.7", async () => {
    const account = await open({ ...INITIALIZED, nonce: 9n });
    assert.equal(account.type, "smart");
    assert.equal(account.address, fixture.account);
    assert.equal(await account.getAddress(), fixture.account);
    assert.equal(account.entryPoint.address, ENTRYPOINT);
    assert.equal(account.entryPoint.version, "0.7");
    assert.equal(await account.isDeployed(), true);
    assert.equal(await account.getNonce(), 9n);
    assert.equal(await account.getNonce({ key: 3n }), (3n << 64n) | 9n);
    assert.equal(await (await open(INITIALIZED, { nonceKey: 4 })).getNonce(), 4n << 64n);
    assert.equal(await (await open(UNDEPLOYED)).isDeployed(), false);
  });

  it("encodes calls for the current configuration and estimates a missing gas budget", async () => {
    const account = await open({ ...INITIALIZED, state: stateWord(ANCHORED | ROTATED, 3n) });
    const callData = await account.encodeCalls([...CALLS, { to: TARGET }]);
    const decoded = decodeExecute4337Calldata(callData);
    assert.equal(decoded.expectedConfig, fixture.commitment);
    assert.equal(decoded.expectedUpdateNonce, 3);
    assert.deepEqual(decoded.calls, [CALLS[0], { to: TARGET, value: 0n, data: "0x", minCallGas: 30_000 }]);
    assert.deepEqual(await account.decodeCalls(callData), decoded.calls);
    // A contract call that is not encoded must not turn into a call with no calldata.
    const contractCall = { to: TARGET, abi: [], functionName: "transfer", minCallGas: 50_000 };
    await assert.rejects(account.encodeCalls([contractCall]), CodecError);
  });

  it("snapshots the full batch and gas options before an asynchronous chain read", async () => {
    const estimateGasOptions = { safetyMarginGas: 0 };
    const account = await open(INITIALIZED, { estimateGasOptions });
    const first = { to: TARGET, value: 0n, data: "0x" as Hex };
    const last = { to: TARGET, value: (1n << 256n) - 1n, minCallGas: 0xffff_ffffn };
    const calls = [first, last];
    const pending = account.encodeCalls(calls);
    first.value = 25n;
    last.to = ZERO_ADDRESS;
    calls.pop();
    estimateGasOptions.safetyMarginGas = 100;
    assert.deepEqual(await account.decodeCalls(await pending), [
      { to: TARGET, value: 0n, data: "0x", minCallGas: 30_000 },
      { to: TARGET, value: (1n << 256n) - 1n, data: "0x", minCallGas: 0xffff_ffff },
    ]);
    assert.deepEqual(await account.decodeCalls(await account.encodeCalls([])), []);
  });

  it("rejects sparse batches and records with inherited call fields", async () => {
    const account = await open(INITIALIZED);
    await assert.rejects(account.encodeCalls(new Array(1)), CodecError);
    await assert.rejects(account.encodeCalls([Object.create(CALLS[0])]), CodecError);
    await assert.rejects(account.encodeCalls([{ ...CALLS[0], minCallGas: 0 }]), /calls\[0\]\.minCallGas/);
    await assert.rejects(account.encodeCalls([{ ...CALLS[0], value: 1n << 256n }]), CodecError);
  });

  it("protects the EntryPoint descriptor and retains the configured signer method", async () => {
    const votingSigner: ToGlauxViemSmartAccountOptions["signer0"] = {
      kind: signer0.kind, key: signer0.key, slotHash: signer0.slotHash,
      signVote: signer0.signVote.bind(signer0), signDigest: signer0.signDigest.bind(signer0),
      signProof: signer0.signProof.bind(signer0),
    };
    const account = await open(INITIALIZED, { signer0: votingSigner });
    const operation = await prepare(account);
    votingSigner.signVote = async () => assert.fail("the replacement signer method was called");
    assert.equal(Reflect.set(account.entryPoint, "address", TARGET), false);
    assert.equal(Reflect.set(account.entryPoint.abi[0].inputs[1], "type", "uint256"), false);
    assert.equal((await open(INITIALIZED)).entryPoint.abi[0].inputs[1].type, "uint192");
    assert.match(await account.signUserOperation(operation), /^0x[0-9a-f]+$/);
  });

  it("signs the operation that creates the account exactly as the core SDK does", async () => {
    const account = await open(UNDEPLOYED, { birth, entry: ENTRY });
    const operation = await prepare(account);
    assert.equal(operation.factory, ENTRY);
    const { userOp } = buildUserOperation({
      sender: fixture.account, nonce: 0, expectedConfig: fixture.commitment, expectedUpdateNonce: 0,
      calls: CALLS, birth, entry: ENTRY, impl: IMPL, ...GAS,
    });
    const expected = await signUserOperation({
      userOp, chainId: CHAIN_ID, validUntil: VALID_UNTIL, opening, signer0, signer1,
    });
    assert.equal(await account.signUserOperation({ ...operation, chainId: CHAIN_ID }), expected.signature);
    assert.equal(await account.signUserOperation(userOp), expected.signature);
    const { sender: _sender, ...withoutSender } = operation;
    assert.equal(await account.signUserOperation(withoutSender), expected.signature);
    assert.equal(decodeUserOpSignature(expected.signature).birth, undefined);
  });

  it("ends the signature with the birth when the clone is deployed and not initialized", async () => {
    const account = await open(UNINITIALIZED, { birth, entry: ENTRY });
    assert.deepEqual(await account.getFactoryArgs(), {});
    const signature = await account.signUserOperation(await prepare(account));
    assert.deepEqual(decodeUserOpSignature(signature).birth, birth);
    const stub = await account.getStubSignature();
    assert.equal(stub.length, signature.length);
    assert.notEqual(stub, signature);
  });

  it("needs no birth once initialized, and gives a stub of the size of the signature", async () => {
    const account = await open(INITIALIZED);
    assert.deepEqual(await account.getFactoryArgs(), {});
    const signature = await account.signUserOperation(await prepare(account));
    const stub = await account.getStubSignature();
    assert.equal(stub.length, signature.length);
    assert.equal(decodeUserOpSignature(stub).birth, undefined);
  });

  it("covers the maximum encoded WebAuthn signature size without using the signer", async () => {
    const webauthn = new WebAuthnP256Signer(new Uint8Array(32).fill(4), {
      authenticatorData: new Uint8Array(255).fill(0xff),
      clientDataFields: new Uint8Array(CF_LEN_MAX).fill(0x61),
    });
    const webauthnOpening = buildCurveOpening(
      { n: 3, slotHashes: [webauthn.slotHash, signer1.slotHash, signer2.slotHash], pqRoot: ZERO_WORD, salt: ZERO_WORD },
      0, webauthn, 1, signer1,
    );
    const state = word((BigInt(curveOpeningCommitment(webauthnOpening)) & ~LOW64) | ANCHORED | ROTATED);
    const account = await open({ ...INITIALIZED, state }, { opening: webauthnOpening, signer0: webauthn });
    const stub = await account.getStubSignature();
    const signature = await account.signUserOperation(await prepare(account));
    const { sig0, birth: suffix } = decodeUserOpSignature(stub);
    assert.equal(sig0.kind, webauthn.kind);
    assert.equal(stub.length, signature.length);
    assert.notEqual(stub, signature);
    assert.equal(suffix, undefined);
  });

  it("checks K1 and K2 factory and clone pairs while retaining the manifest opt-in", async () => {
    for (const raw of [TESTNET_CANDIDATE_K1_MANIFEST, TESTNET_CANDIDATE_K2_MANIFEST]) {
      assert.throws(() => loadDeploymentManifest(raw), NonCanonicalManifestError);
      const manifest = loadDeploymentManifest(raw, { allowNonCanonical: true });
      const pin = deploymentInitHash(manifest);
      const { account: address, birthSegment } = await classicalBirth(pin);
      const make = (extra: object) => toGlauxViemSmartAccount({
        client: chainClient(UNDEPLOYED), address, opening, signer0, signer1, birth: decodeBirthSegment(birthSegment),
        entry: manifest.addresses.Entry, ...extra,
      });
      const account = await make({});
      assert.equal((await account.getFactoryArgs()).factory, manifest.addresses.Entry);
      const signature = unwrapErc6492Signature(await account.signMessage({ message: "" }));
      assert.equal(signature.wrapped && signature.factory, manifest.addresses.Entry);
      assert.equal(decodeUserOpSignature(await account.getStubSignature()).birth, undefined);
      await assert.rejects(make({ initHash: ZERO_WORD }), /another clone implementation/);
      await assert.rejects(make({ address: TARGET }), /does not give options.address/);
      await assert.rejects(make({ entry: TARGET }), /initHash or options.impl/);
      await assert.rejects(make({ entry: ZERO_ADDRESS, impl: manifest.addresses.I }), CodecError);
    }
    await assert.rejects(open(UNDEPLOYED, { birth, entry: TESTNET_CANDIDATE_K2_MANIFEST.addresses.Entry }), CommitmentError);
    await assert.rejects((await open(UNDEPLOYED)).getStubSignature(), /options\.birth/);
  });

  it("signs messages and typed data through ERC-1271, wrapped in ERC-6492 until initialized", async () => {
    const mail = {
      domain: {
        name: "Ether Mail", version: "1", chainId: 1,
        verifyingContract: "0xcccccccccccccccccccccccccccccccccccccccc",
      },
      types: {
        Person: [{ name: "name", type: "string" }, { name: "wallet", type: "address" }],
        Mail: [{ name: "from", type: "Person" }, { name: "to", type: "Person" }, { name: "contents", type: "string" }],
      },
      primaryType: "Mail",
      message: {
        from: { name: "Cow", wallet: "0xCD2a3d9F938E13CD947Ec05AbC7FE734Df8DD826" },
        to: { name: "Bob", wallet: "0xbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb" },
        contents: "Hello, Bob!",
      },
    };
    const reference = async (hash: Hex): Promise<Hex> =>
      (await signErc1271Message({
        account: fixture.account, chainId: CHAIN_ID, hash, validUntil: VALID_UNTIL, opening, signer0, signer1,
      })).signature;
    // The digest of the example of EIP-712, and the EIP-191 hash of "hello world".
    const mailSignature = await reference("0xbe609aee343fb3c4b28e1df9e632fca64fcfaede20f02e86244efddf30957bd2");
    const helloSignature = await reference("0xd9eba16ed0ecae432b71fe008c98cc872bb4cc214d3220a36f365326cf807d68");

    const initialized = await open(INITIALIZED);
    assert.equal(await initialized.signTypedData(mail), mailSignature);
    assert.equal(await initialized.signMessage({ message: "hello world" }), helloSignature);
    assert.equal(await initialized.signMessage({ message: { raw: "0x68656C6C6F20776F726C64" } }), helloSignature);
    const emptySignature = await reference("0x5f35dce98ba4fba25530a026ed80b2cecdaa31091ba4958b99b52ea1d068adad");
    assert.equal(await initialized.signMessage({ message: "" }), emptySignature);
    assert.equal(await initialized.signMessage({ message: { raw: new Uint8Array() } }), emptySignature);
    const domainSignature = await reference("0x494ba849a0e9012394cbd40c1e0db0fff4f9b4929c941c07d0495102365110c7");
    assert.equal(await initialized.signTypedData({ primaryType: "EIP712Domain", domain: { name: "Glaux" } }), domainSignature);
    await assert.rejects(initialized.signMessage({ message: { raw: "0X68656c6c6f" as Hex } }), CodecError);

    for (const chain of [UNDEPLOYED, UNINITIALIZED]) {
      const account = await open(chain, { birth, entry: ENTRY });
      const unwrapped = unwrapErc6492Signature(await account.signMessage({ message: "hello world" }));
      assert.equal(unwrapped.wrapped, true);
      assert.equal(unwrapped.innerSignature, helloSignature);
    }
  });

  it("hashes arrays and refuses typed data that does not fit its types", async () => {
    const account = await open(INITIALIZED);
    const sign = (type: string, value: unknown, extra: object = {}) =>
      account.signTypedData({ types: { Item: [{ name: "x", type }] }, primaryType: "Item", message: { x: value }, ...extra });
    assert.notEqual(await sign("uint8[]", [1, 2]), await sign("uint8[]", [2, 1]));
    assert.equal(await sign("uint8", "0xff"), await sign("uint8", 255n));
    assert.equal(await sign("int8", -1), await sign("int8", "-1"));
    for (const [type, value] of [
      ["uint8", 256], ["uint8", -1], ["uint8", 1.5], ["int8", 128], ["uint7", 1], ["uint08", 1], ["bool", 1],
      ["string", 1], ["bytes4", "0x11"], ["bytes33", `0x${"11".repeat(33)}`], ["address", "0x11"], ["uint8[2]", [1]],
      ["uint8[0]", []], ["uint8[01]", [1]], ["Unknown", {}], ["uint8", undefined],
    ] as const) {
      await assert.rejects(sign(type, value), CodecError, `${type} ${String(value)}`);
    }
    await assert.rejects(sign("uint8", 1, { primaryType: "EIP712Domain" }), CodecError);
    await assert.rejects(sign("uint8", 1, { types: undefined }), CodecError);
  });

  it("checks EIP-712 member types even when arrays are empty", async () => {
    const account = await open(INITIALIZED);
    const sign = (type: string, value: unknown) =>
      account.signTypedData({
        types: {
          Item: [{ name: "items", type }],
          Entry: [{ name: "amount", type: "uint256" }],
        },
        primaryType: "Item",
        message: { items: value },
      });
    for (const [type, value] of [
      ["uint", 1n], ["int", -1n], ["uint08[]", []], ["Unknown[]", []],
      ["uint8[01][]", []], ["bytes33[][]", [[]]], ["uint7[]", []],
    ] as const) {
      await assert.rejects(sign(type, value), CodecError);
    }
    assert.match(await sign("Entry[][]", [[]]), /^0x[0-9a-f]+$/);
  });

  it("rejects sparse and cyclic typed data and inherited signing fields", async () => {
    const account = await open(INITIALIZED);
    const primaryType = "Node";
    const types = { Node: [{ name: "children", type: "Node[]" }] };
    const sign = (message: unknown) => account.signTypedData({ types, primaryType, message });
    const cyclic: { children: unknown[] } = { children: [] };
    cyclic.children.push(cyclic);
    await assert.rejects(sign(cyclic), { name: "CodecError", message: /circular/ });
    await assert.rejects(sign({ children: new Array(1) }), CodecError);
    await assert.rejects(sign(Object.create({ children: [] })), CodecError);
    await assert.rejects(account.signTypedData({ types: { Node: new Array(1) }, primaryType, message: {} }), CodecError);
    await assert.rejects(account.signMessage({ message: Object.create({ raw: "0x" }) }), CodecError);
    await assert.rejects(account.signMessage(null as never), CodecError);
    const leaf = { children: [] };
    assert.equal(await sign({ children: [leaf, leaf] }), await sign({ children: [leaf, { children: [] }] }));
  });

  it("hashes large typed arrays without spreading their elements as function arguments", async () => {
    const account = await open(INITIALIZED);
    const values = new Array<boolean>(150_000).fill(false);
    const sign = () => account.signTypedData({
      primaryType: "Flags", types: { Flags: [{ name: "values", type: "bool[]" }] }, message: { values },
    });
    const original = await sign();
    values[values.length - 1] = true;
    assert.notEqual(await sign(), original);
  });

  it("refuses to sign an operation that the account would not run", async () => {
    const account = await open(INITIALIZED);
    const operation = await prepare(account);
    const factoryArgs = await (await open(UNDEPLOYED, { birth, entry: ENTRY })).getFactoryArgs();
    for (const change of [
      { chainId: 1 }, { sender: TARGET }, { callGasLimit: 90_000n }, factoryArgs,
    ]) {
      const changed = { ...operation, ...change } as unknown as GlauxViemUserOperation;
      await assert.rejects(account.signUserOperation(changed), CommitmentError);
    }
    const packedOnly = { ...operation, paymasterAndData: "0x11" };
    await assert.rejects(account.signUserOperation(packedOnly), CodecError);
    const emptyCallData = await account.encodeCalls([]);
    await assert.rejects(
      account.signUserOperation({ ...operation, callData: emptyCallData, callGasLimit: 0n }),
      CommitmentError,
    );
    const updated = await open({ ...INITIALIZED, state: stateWord(ANCHORED | ROTATED, 1n) });
    await assert.rejects(updated.signUserOperation(operation), /another configuration nonce/);
    const undeployed = await open(UNDEPLOYED, { birth, entry: ENTRY });
    await assert.rejects(undeployed.signUserOperation(operation), /factory/);
  });

  it("refuses an account state that its curve keys do not serve", async () => {
    const foreign = word((1n << 200n) | ANCHORED | ROTATED);
    for (const chain of [
      { ...INITIALIZED, state: stateWord(ANCHORED | ROTATED | MODE_PQ) },
      { ...INITIALIZED, state: stateWord(ANCHORED) },
      { ...INITIALIZED, state: foreign },
      { ...INITIALIZED, code: "0x6000" as Hex },
    ]) {
      const account = await open(chain);
      await assert.rejects(account.encodeCalls(CALLS), CommitmentError);
      await assert.rejects(account.signMessage({ message: "hello" }), CommitmentError);
    }
    const unknownBirth = await open(UNDEPLOYED);
    await assert.rejects(unknownBirth.getFactoryArgs(), /options\.birth/);
    await assert.rejects(unknownBirth.signMessage({ message: "hello" }), /options\.birth/);
  });

  it("enforces the maximum unsponsored fee before requesting a signature", async () => {
    const fee = (GAS.callGasLimit + GAS.verificationGasLimit + GAS.preVerificationGas) * GAS.maxFeePerGas;
    const account = await open(INITIALIZED, { maxOperationFeeWei: fee });
    const operation = await prepare(account);
    assert.match(await account.signUserOperation(operation), /^0x[0-9a-f]+$/);
    assert.match(await account.signUserOperation({ ...operation, preVerificationGas: GAS.preVerificationGas - 1n }),
      /^0x[0-9a-f]+$/);

    const aboveCeiling = { ...operation, preVerificationGas: GAS.preVerificationGas + 1n };
    const guarded = await open(INITIALIZED, {
      maxOperationFeeWei: fee,
      validUntil: () => assert.fail("the signing path must not run above the fee ceiling"),
    });
    const error = { name: "CommitmentError", message: /exceeds maxOperationFeeWei/ };
    await assert.rejects(guarded.signUserOperation(aboveCeiling), error);
    const packed = {
      ...PACKED, nonce: operation.nonce, initCode: "0x", callData: operation.callData,
      preVerificationGas: aboveCeiling.preVerificationGas, paymasterAndData: "0x",
    } as const;
    await assert.rejects(guarded.signUserOperation(packed), error);

    const sponsored = {
      ...aboveCeiling, paymaster: TARGET, paymasterVerificationGasLimit: 70_000n, paymasterPostOpGasLimit: 1n,
    };
    assert.match(await account.signUserOperation(sponsored), /^0x[0-9a-f]+$/);
    await assert.rejects(guarded.signUserOperation({ ...sponsored, paymaster: ZERO_ADDRESS }), {
      name: "CommitmentError", message: /nonzero paymaster/,
    });
    const zeroCeiling = await open(INITIALIZED, { maxOperationFeeWei: 0 });
    await assert.rejects(zeroCeiling.signUserOperation(operation), error);
  });

  it("checks its options before any key is used", async () => {
    await assert.rejects(open(INITIALIZED, { chainId: 1 }), CommitmentError);
    await assert.rejects(open(INITIALIZED, { signer1: signer2 }), SignerError);
    await assert.rejects(open(INITIALIZED, { birth }), /options\.entry/);
    await assert.rejects(open(INITIALIZED, { address: TARGET, birth, entry: ENTRY }), CommitmentError);
    await assert.rejects(open(INITIALIZED, { maxOperationFeeWei: -1n }), CodecError);
    const misspelt = { nonceKeys: 1 };
    await assert.rejects(open(INITIALIZED, misspelt as object), CodecError);
  });

  it("checks strict chain quantities, network switches and nonce lane boundaries", async () => {
    for (const chainId of ["0x0", "0x00", "0x014a34", "-0x1", "0x", `0x1${"0".repeat(64)}`]) {
      await assert.rejects(open({ ...INITIALIZED, chainId }), CodecError);
    }
    const maxKey = (1n << 192n) - 1n;
    const chain = { ...INITIALIZED, chainId: `0x${CHAIN_ID.toString(16)}`, nonce: (1n << 64n) - 1n };
    const account = await open(chain, { nonceKey: maxKey, validUntil: () => assert.fail("the key must not be used") });
    assert.equal(await account.getNonce(), (1n << 256n) - 1n);
    await assert.rejects(account.getNonce({ key: maxKey + 1n }), CodecError);
    await assert.rejects(account.getNonce({ key: -1n }), CodecError);
    await assert.rejects(account.getNonce(Object.create({ key: 1n })), CodecError);
    const operation = await prepare(account);
    chain.chainId = "0x1";
    await assert.rejects(account.getNonce(), /switched networks/);
    await assert.rejects(account.signUserOperation(operation), /switched networks/);
    await assert.rejects(account.signMessage({ message: "hello" }), /switched networks/);
  });
});

// ---------------------------------------------------------------------------------------------------------------
// The bundler client.
// ---------------------------------------------------------------------------------------------------------------

const URL_WITH_KEY = "https://bundler.example.invalid/rpc?apikey=private-key";

interface RpcRequest {
  readonly jsonrpc: string;
  readonly id: number;
  readonly method: string;
  readonly params: readonly unknown[];
}
interface Reply {
  readonly status?: number;
  /** Fields that replace or complete those of a JSON-RPC answer. */
  readonly json?: object;
  /** A body that is not a JSON-RPC answer. */
  readonly text?: string;
}
type Handler = (request: RpcRequest) => Reply | Promise<Reply>;

function bundler(
  handler: Handler,
  options: Partial<GlauxBundlerClientOptions> = {},
  probes: Partial<Record<"eth_chainId" | "eth_supportedEntryPoints", Reply>> = {},
) {
  const requests: RpcRequest[] = [];
  const headers: Record<string, string>[] = [];
  const fetch: GlauxFetch = async (url, init) => {
    assert.equal(url, URL_WITH_KEY);
    assert.equal(init.method, "POST");
    const request = JSON.parse(init.body) as RpcRequest;
    requests.push(request);
    headers.push(init.headers);
    const reply = request.method === "eth_chainId" ? probes.eth_chainId ?? result(`0x${CHAIN_ID.toString(16)}`)
      : request.method === "eth_supportedEntryPoints" ? probes.eth_supportedEntryPoints ?? result([ENTRYPOINT])
        : await handler(request);
    const { status = 200, json, text } = reply;
    const body = text ?? JSON.stringify({ jsonrpc: "2.0", id: request.id, ...json });
    return { ok: status >= 200 && status < 300, status, text: async () => body };
  };
  return { client: createGlauxBundlerClient({ url: URL_WITH_KEY, fetch, ...options }), requests, headers };
}

const result = (value: unknown): Reply => ({ json: { result: value } });

function fails(kind: GlauxBundlerErrorKind, fields: Partial<GlauxBundlerError> = {}) {
  return (error: unknown): boolean => {
    assert.ok(error instanceof GlauxBundlerError);
    assert.ok(error instanceof GlauxError && isGlauxErrorLike(error));
    assert.equal(error.code, "BUNDLER");
    assert.equal(error.kind, kind);
    assert.doesNotMatch(error.message, /private-key|example\.invalid/);
    for (const [name, value] of Object.entries(fields)) {
      assert.deepEqual(error[name as keyof GlauxBundlerError], value);
    }
    return true;
  };
}

const OPERATION = {
  sender: fixture.account,
  nonce: 7n,
  factory: ENTRY,
  factoryData: "0xc0de",
  callData: "0x1234",
  ...GAS,
  paymaster: TARGET,
  paymasterVerificationGasLimit: 70_000n,
  paymasterPostOpGasLimit: 1n,
  paymasterData: "0xfeed",
  signature: "0xbeef",
} as const satisfies GlauxViemUserOperation;
const HEX_128 = (value: bigint): string => value.toString(16).padStart(32, "0");
const PACKED = {
  sender: fixture.account,
  nonce: 7n,
  initCode: `${ENTRY}c0de`,
  callData: "0x1234",
  accountGasLimits: `0x${HEX_128(GAS.verificationGasLimit)}${HEX_128(GAS.callGasLimit)}`,
  preVerificationGas: GAS.preVerificationGas,
  gasFees: `0x${HEX_128(GAS.maxPriorityFeePerGas)}${HEX_128(GAS.maxFeePerGas)}`,
  paymasterAndData: `${TARGET}${HEX_128(70_000n)}${HEX_128(1n)}feed`,
  signature: "0xbeef",
} as const;
const HASH = computeUserOpHash(PACKED, CHAIN_ID);
const TX_HASH: Hex = `0x${"aa".repeat(32)}`;
const BLOCK_HASH: Hex = `0x${"bb".repeat(32)}`;
const RECEIPT = {
  userOpHash: HASH,
  entryPoint: ENTRYPOINT,
  sender: fixture.account,
  nonce: "0x7",
  paymaster: null,
  actualGasCost: "0x64",
  actualGasUsed: "0x32",
  success: true,
  logs: [{ address: TARGET, topics: [TX_HASH], data: "0x" }],
  receipt: { transactionHash: TX_HASH, blockHash: BLOCK_HASH, blockNumber: "0x10", status: "0x1" },
};

describe("createGlauxBundlerClient", () => {
  it("lists the entry points and sends the configured headers", async () => {
    const configHeaders = { "X-Project": "demo" };
    const { client, requests, headers } = bundler(() => assert.fail(), {
      headers: configHeaders,
    }, { eth_supportedEntryPoints: result([ENTRYPOINT.toUpperCase().replace("0X", "0x")]) });
    configHeaders["X-Project"] = "changed";
    const first = await client.getSupportedEntryPoints();
    assert.deepEqual(first, [ENTRYPOINT]);
    assert.deepEqual(requests, [{ jsonrpc: "2.0", id: 1, method: "eth_supportedEntryPoints", params: [] }]);
    assert.deepEqual(headers, [{ "x-project": "demo", "content-type": "application/json" }]);
    Reflect.set(first, "0", TARGET);
    Reflect.set(headers[0] as object, "x-project", "changed");
    assert.deepEqual(await client.getSupportedEntryPoints(), [ENTRYPOINT]);
    assert.deepEqual(headers[1], { "x-project": "demo", "content-type": "application/json" });
  });

  it("estimates an operation whose gas is not known yet", async () => {
    const { client, requests } = bundler(() =>
      result({ preVerificationGas: "0x1", verificationGasLimit: "0x2", callGasLimit: "0x3", paymasterPostOpGasLimit: "0x0" }));
    const draft = { sender: fixture.account, nonce: 7n, callData: "0x1234", signature: "0xbeef" } as const;
    assert.deepEqual(await client.estimateUserOperationGas(draft), {
      preVerificationGas: 1n, verificationGasLimit: 2n, callGasLimit: 3n,
    });
    assert.deepEqual(requests.map(({ method }) => method), ["eth_supportedEntryPoints", "eth_estimateUserOperationGas"]);
    assert.deepEqual(requests[1]?.params, [
      {
        ...draft, nonce: "0x7", callGasLimit: "0x0", verificationGasLimit: "0x0", preVerificationGas: "0x0",
        maxFeePerGas: "0x0", maxPriorityFeePerGas: "0x0",
      },
      ENTRYPOINT,
    ]);
  });

  it("rejects estimates outside uint64 for every gas field", async () => {
    const limit = (1n << 64n) - 1n;
    const gas = {
      preVerificationGas: "0xffffffffffffffff", verificationGasLimit: "0xffffffffffffffff",
      callGasLimit: "0xffffffffffffffff", paymasterVerificationGasLimit: "0xffffffffffffffff",
      paymasterPostOpGasLimit: "0xffffffffffffffff",
    };
    const { client } = bundler(() => result(gas));
    assert.deepEqual(await client.estimateUserOperationGas(OPERATION), {
      preVerificationGas: limit, verificationGasLimit: limit, callGasLimit: limit,
      paymasterVerificationGasLimit: limit, paymasterPostOpGasLimit: limit,
    });
    for (const field of Object.keys(gas)) {
      const { client } = bundler(() => result({ ...gas, [field]: "0x10000000000000000" }));
      await assert.rejects(client.estimateUserOperationGas(OPERATION), fails("response"), field);
    }
  });

  it("rejects noncanonical quantities and gas estimates that introduce sponsorship", async () => {
    const gas = { preVerificationGas: "0x0", verificationGasLimit: "0x2", callGasLimit: "0xA" };
    for (const callGasLimit of ["0x00", "0x01", "0x", "-0x1", "0x1\n", `0x1${"0".repeat(64)}`]) {
      const { client } = bundler(() => result({ ...gas, callGasLimit }));
      await assert.rejects(client.estimateUserOperationGas(OPERATION), fails("response"));
    }
    const { client } = bundler(() => result({ ...gas, paymasterPostOpGasLimit: "0x5" }));
    const draft = { sender: OPERATION.sender, nonce: 0n, callData: "0x", signature: "0xab" } as const;
    await assert.rejects(client.estimateUserOperationGas(draft), fails("response"));
    assert.deepEqual(await client.estimateUserOperationGas(OPERATION), {
      preVerificationGas: 0n, verificationGasLimit: 2n, callGasLimit: 10n, paymasterPostOpGasLimit: 5n,
    });
  });

  it("checks the chain and EntryPoint support before gas estimation or submission", async () => {
    for (const chain of ["0x1", "0x014a34", "0x0", "0x", CHAIN_ID]) {
      const { client, requests } = bundler(() => assert.fail(), { chainId: CHAIN_ID }, { eth_chainId: result(chain) });
      await assert.rejects(client.sendUserOperation(OPERATION), fails("response", { method: "eth_chainId" }));
      assert.deepEqual(requests.map(({ method }) => method), ["eth_chainId"]);
    }
    const { client, requests } = bundler(() => assert.fail(), {}, { eth_supportedEntryPoints: result([TARGET]) });
    await assert.rejects(client.estimateUserOperationGas(OPERATION), fails("response", { method: "eth_supportedEntryPoints" }));
    assert.deepEqual(requests.map(({ method }) => method), ["eth_supportedEntryPoints"]);
    assert.deepEqual(await client.getSupportedEntryPoints(), [TARGET]);
  });

  it("submits the unpacked and the packed form alike and checks the hash", async () => {
    const { client, requests } = bundler(() => result(HASH), { chainId: CHAIN_ID });
    assert.equal(await client.sendUserOperation(OPERATION), HASH);
    assert.equal(await client.sendUserOperation(PACKED), HASH);
    assert.deepEqual(requests.map(({ method }) => method), [
      "eth_chainId", "eth_supportedEntryPoints", "eth_sendUserOperation",
      "eth_chainId", "eth_supportedEntryPoints", "eth_sendUserOperation",
    ]);
    for (const request of requests.filter(({ method }) => method === "eth_sendUserOperation")) {
      assert.deepEqual(request.params, [encodeUserOpForBundlerRpc(PACKED), ENTRYPOINT]);
    }
    const lying = bundler(() => result(TX_HASH), { chainId: CHAIN_ID }).client;
    await assert.rejects(lying.sendUserOperation(OPERATION), fails("response", { method: "eth_sendUserOperation" }));
    // Without a chain id the hash cannot be computed: only its form is checked.
    assert.equal(await bundler(() => result(TX_HASH)).client.sendUserOperation(OPERATION), TX_HASH);
  });

  it("refuses a malformed operation before any request", async () => {
    const { client, requests } = bundler(() => result(HASH));
    const { callGasLimit: _gas, ...withoutGas } = OPERATION;
    const { factory: _factory, ...withoutFactory } = OPERATION;
    for (const operation of [
      withoutGas, withoutFactory, { ...OPERATION, signature: "0x" }, { ...OPERATION, nonce: -1n },
      { ...OPERATION, sender: "0x11" }, { ...OPERATION, initCode: "0x11" },
    ]) {
      await assert.rejects(client.sendUserOperation(operation as unknown as GlauxViemUserOperation), CodecError);
    }
    await assert.rejects(
      client.estimateUserOperationGas({ ...OPERATION, gasFees: PACKED.gasFees } as unknown as GlauxViemUserOperation),
      CodecError,
    );
    await assert.rejects(client.getUserOperationReceipt({ hash: "0x11" }), CodecError);
    await assert.rejects(client.request({ method: "" }), CodecError);
    await assert.rejects(
      client.request({ method: "eth_blockNumber", params: "bad" as unknown as readonly unknown[] }),
      CodecError,
    );
    await assert.rejects(client.request({ method: "eth_blockNumber", params: [1n] }), CodecError);
    await assert.rejects(client.request({ method: "eth_blockNumber", params: new Array(1) }), CodecError);
    await assert.rejects(client.request({ method: "eth_blockNumber", params: [new Array(1)] }), CodecError);
    await assert.rejects(client.request({ method: "eth_blockNumber", params: [{ value: Infinity }] }), CodecError);
    await assert.rejects(client.sendUserOperation(Object.create(OPERATION)), CodecError);
    assert.equal(requests.length, 0);
  });

  it("refuses uint120 overflows and incompatible factory, paymaster or authorization data before sending", async () => {
    const { client, requests } = bundler(() => result(HASH));
    const overflow = 1n << 120n;
    for (const field of [
      "callGasLimit", "verificationGasLimit", "preVerificationGas", "maxFeePerGas", "maxPriorityFeePerGas",
      "paymasterVerificationGasLimit", "paymasterPostOpGasLimit",
    ]) {
      await assert.rejects(client.sendUserOperation({ ...OPERATION, [field]: overflow }), CodecError, field);
    }
    await assert.rejects(client.sendUserOperation({ ...PACKED, gasFees: `0x${HEX_128(1n)}${HEX_128(overflow)}` }), CodecError);
    await assert.rejects(client.sendUserOperation({ ...OPERATION, factoryData: undefined }), CodecError);
    await assert.rejects(client.estimateUserOperationGas({ ...OPERATION, factory: ZERO_ADDRESS }), CodecError);
    await assert.rejects(client.sendUserOperation({ ...PACKED, initCode: "0x1234" }), CodecError);
    await assert.rejects(client.sendUserOperation({ ...OPERATION, paymaster: ZERO_ADDRESS }), CommitmentError);
    await assert.rejects(client.estimateUserOperationGas({ ...PACKED, paymasterAndData: TARGET }), CommitmentError);
    const authorization = { authorization: {} };
    const wireAuthorization = { eip7702Auth: {} };
    await assert.rejects(client.sendUserOperation({ ...OPERATION, ...authorization }), /EIP-7702/);
    await assert.rejects(client.estimateUserOperationGas({ ...OPERATION, ...wireAuthorization }), /EIP-7702/);
    assert.equal(requests.length, 0);
    assert.equal(await client.sendUserOperation({ ...OPERATION, factoryData: "0x", maxFeePerGas: overflow - 1n }), HASH);
  });

  it("refuses orphan paymaster gas limits on both input and bundler answers", async () => {
    const { paymaster: _paymaster, paymasterData: _paymasterData, ...withoutPaymaster } = OPERATION;
    const { client, requests } = bundler(() => result(HASH));
    await assert.rejects(client.estimateUserOperationGas(withoutPaymaster), /requires userOperation.paymaster/);
    await assert.rejects(client.sendUserOperation(withoutPaymaster), /requires userOperation.paymaster/);
    assert.equal(requests.length, 0);

    const { paymaster: _rpcPaymaster, paymasterData: _rpcPaymasterData, ...rpcOperation } =
      encodeUserOpForBundlerRpc(PACKED);
    const byHash = (userOperation: object) =>
      bundler(() => result({ userOperation, entryPoint: ENTRYPOINT })).client.getUserOperation({ hash: HASH });
    await assert.rejects(byHash(rpcOperation), fails("response"));
    const zeroGas = { ...rpcOperation, paymasterVerificationGasLimit: "0x0", paymasterPostOpGasLimit: "0x0" };
    assert.equal((await byHash(zeroGas))?.userOperation.paymaster, undefined);
  });

  it("reads an operation by hash and refuses one with another hash", async () => {
    const mined = {
      userOperation: encodeUserOpForBundlerRpc(PACKED), entryPoint: ENTRYPOINT,
      transactionHash: TX_HASH, blockHash: BLOCK_HASH, blockNumber: "0x10",
    };
    const { client } = bundler(() => result(mined), { chainId: CHAIN_ID });
    assert.deepEqual(await client.getUserOperation({ hash: HASH }), {
      userOperation: OPERATION, entryPoint: ENTRYPOINT,
      transactionHash: TX_HASH, blockHash: BLOCK_HASH, blockNumber: 16n,
    });
    await assert.rejects(client.getUserOperation({ hash: TX_HASH }), fails("response"));
    const pending = { ...mined, transactionHash: null, blockHash: null, blockNumber: null };
    assert.deepEqual(await bundler(() => result(pending)).client.getUserOperation({ hash: HASH }), {
      userOperation: OPERATION, entryPoint: ENTRYPOINT,
    });
    const orphanFactoryData = {
      ...pending,
      userOperation: { ...pending.userOperation, factory: null, factoryData: "0xc0de" },
    };
    await assert.rejects(bundler(() => result(orphanFactoryData)).client.getUserOperation({ hash: HASH }), fails("response"));
    const orphanGasFees = {
      ...pending,
      userOperation: { ...pending.userOperation, gasFees: PACKED.gasFees },
    };
    await assert.rejects(bundler(() => result(orphanGasFees)).client.getUserOperation({ hash: HASH }), fails("response"));
    const mixed = { ...mined, userOperation: { ...mined.userOperation, accountGasLimits: PACKED.accountGasLimits } };
    await assert.rejects(bundler(() => result(mixed)).client.getUserOperation({ hash: HASH }), fails("response"));
    await assert.rejects(
      bundler(() => result({ ...mined, blockHash: null })).client.getUserOperation({ hash: HASH }),
      fails("response"),
    );
    assert.equal(await bundler(() => result(null)).client.getUserOperation({ hash: HASH }), undefined);
  });

  it("reads a receipt, and answers undefined while there is none", async () => {
    const { client } = bundler(() => result(RECEIPT));
    assert.deepEqual(await client.getUserOperationReceipt({ hash: HASH }), {
      userOpHash: HASH, entryPoint: ENTRYPOINT, sender: fixture.account, nonce: 7n,
      actualGasCost: 100n, actualGasUsed: 50n, success: true, logs: RECEIPT.logs,
      receipt: { transactionHash: TX_HASH, blockHash: BLOCK_HASH, blockNumber: 16n },
    });
    assert.equal(await bundler(() => result(null)).client.getUserOperationReceipt({ hash: HASH }), undefined);
  });

  it("rejects receipts with failed transactions, removed logs or mismatched inclusion data", async () => {
    const log = RECEIPT.logs[0];
    for (const change of [
      { logs: [{ ...log, removed: true }] },
      { logs: [{ ...log, transactionHash: BLOCK_HASH }] },
      { logs: [{ ...log, blockNumber: "0x11" }] },
      { logs: [{ ...log, topics: Array(5).fill(TX_HASH) }] },
      { receipt: { ...RECEIPT.receipt, status: "0x0" } },
      { receipt: { ...RECEIPT.receipt, blockNumber: "0x010" } },
    ]) {
      const { client } = bundler(() => result({ ...RECEIPT, ...change }));
      await assert.rejects(client.getUserOperationReceipt({ hash: HASH }), fails("response"));
    }
  });

  it("types JSON-RPC, HTTP and network failures", async () => {
    const error = { code: -32500, message: "AA23 reverted", data: { reason: "0x" } };
    const rpc = { rpcCode: -32500, rpcData: { reason: "0x" }, method: "eth_sendUserOperation" };
    const send = (handler: Handler) => bundler(handler).client.sendUserOperation(OPERATION);
    await assert.rejects(send(() => ({ json: { error } })), fails("rpc", rpc));
    await assert.rejects(send(() => ({ json: { error, id: null } })), fails("response"));
    await assert.rejects(
      send(() => ({ json: { error: { code: -32700, message: "parse error" }, id: null } })),
      fails("rpc", { rpcCode: -32700 }),
    );
    await assert.rejects(send(() => ({ status: 400, json: { error } })), fails("rpc", { ...rpc, status: 400 }));
    await assert.rejects(send(() => ({ status: 429, json: { error } })), fails("http", { status: 429 }));
    await assert.rejects(send(() => ({ status: 408, json: { error } })), fails("http", { status: 408 }));
    await assert.rejects(send(() => ({ status: 503, json: { error } })), fails("http", { status: 503 }));
    await assert.rejects(send(() => ({ status: 502, text: "<html>" })), fails("http", { status: 502 }));
    await assert.rejects(send(() => ({ status: 401, text: "" })), fails("http", { status: 401 }));
    await assert.rejects(send(() => ({ status: 400, json: { error, id: 120 } })), fails("http", { status: 400 }));
    await assert.rejects(send(() => ({ status: 400, json: { result: HASH } })), fails("http", { status: 400 }));
    await assert.rejects(send(() => ({ json: { error: { code: 2 ** 53, message: "unsafe code" } } })), fails("response"));
    const cause = new TypeError("fetch failed");
    await assert.rejects(send(() => { throw cause; }), fails("network", { cause: undefined }));
  });

  it("redacts credentials from bundler errors and drops raw transport causes", async () => {
    const bearer = "fixture-header-value";
    const rpcError = {
      code: -32500,
      message: `AA23 reverted at ${URL_WITH_KEY}`,
      data: { endpoints: [URL_WITH_KEY, { [bearer]: "private-key" }], reason: "0x" },
    };
    const options = { headers: { authorization: `Bearer ${bearer}` } };
    const rpc = bundler(() => ({ json: { error: rpcError } }), options).client;
    await assert.rejects(rpc.sendUserOperation(OPERATION), (error: unknown) => {
      fails("rpc", { rpcCode: -32500 })(error);
      assert.ok(error instanceof GlauxBundlerError);
      assert.match(error.message, /AA23 reverted at \*\*\*\*/);
      assert.deepEqual(error.rpcData, { endpoints: ["****", { "****": "****" }], reason: "0x" });
      return true;
    });
    const network = bundler(() => {
      throw new GlauxBundlerError("network", "eth_sendUserOperation", URL_WITH_KEY, { cause: new Error(bearer) });
    }, options).client;
    await assert.rejects(network.sendUserOperation(OPERATION), fails("network", { cause: undefined }));
  });

  it("does not over-redact RPC methods, AA errors, numeric rpcData, or hex reverts on Pimlico-style URLs", async () => {
    const queryCredential = ["pim", "fixture", "123"].join("_");
    const headerCredential = ["tok", "fixture", "456"].join("_");
    const pimlicoUrl = `https://api.pimlico.io/v2/1/rpc?${"api" + "key"}=${queryCredential}`;
    const makeClient = (handler: Handler) => {
      const fetch: GlauxFetch = async (url, init) => {
        assert.equal(url, pimlicoUrl);
        const request = JSON.parse(init.body) as RpcRequest;
        const reply = request.method === "eth_supportedEntryPoints" ? result([ENTRYPOINT]) : await handler(request);
        const { status = 200, json, text } = reply;
        const body = text ?? JSON.stringify({ jsonrpc: "2.0", id: request.id, ...json });
        return { ok: status >= 200 && status < 300, status, text: async () => body };
      };
      return createGlauxBundlerClient({
        url: pimlicoUrl,
        fetch,
        headers: { Authorization: `Bearer ${headerCredential}` },
      });
    };

    const sendClient = makeClient(() => ({
      json: {
        error: {
          code: -32500,
          message: `AA21 didnt pay prefund at ${pimlicoUrl} (k=${queryCredential}, t=${headerCredential}, type=application/json)`,
          data: {
            code: 1,
            revert: "0x08c379a000000001",
            leaked: [pimlicoUrl, "https://api.pimlico.io/v2/1/rpc", queryCredential, headerCredential],
          },
        },
      },
    }));
    await assert.rejects(sendClient.sendUserOperation(OPERATION), (error: unknown) => {
      assert.ok(error instanceof GlauxBundlerError);
      assert.equal(error.kind, "rpc");
      assert.equal(error.method, "eth_sendUserOperation");
      assert.equal(error.rpcCode, -32500);
      assert.equal(
        error.message,
        "eth_sendUserOperation was refused (-32500): AA21 didnt pay prefund at **** (k=****, t=****, type=application/json)",
      );
      assert.doesNotMatch(error.message, /pimlico/i);
      assert.ok(!error.message.includes(queryCredential));
      assert.ok(!error.message.includes(headerCredential));
      assert.deepEqual(error.rpcData, {
        code: 1,
        revert: "0x08c379a000000001",
        leaked: ["****", "****", "****", "****"],
      });
      assert.equal(typeof (error.rpcData as { code: unknown }).code, "number");
      return true;
    });

    const rpcModulesClient = makeClient(() => ({
      json: {
        error: {
          code: -32601,
          message: "method rpc_modules not found",
          data: { code: 1 },
        },
      },
    }));
    await assert.rejects(rpcModulesClient.request({ method: "rpc_modules" }), (error: unknown) => {
      assert.ok(error instanceof GlauxBundlerError);
      assert.equal(error.kind, "rpc");
      assert.equal(error.method, "rpc_modules");
      assert.equal(error.message, "rpc_modules was refused (-32601): method rpc_modules not found");
      assert.deepEqual(error.rpcData, { code: 1 });
      return true;
    });
  });

  it("redacts numeric credentials and the raw text of query credentials, but not a chain id", async () => {
    const numeric = "9081726354";
    const rawQuery = "fixture+raw%2fvalue";
    const bareQuery = "fixture-bare-value";
    const url = `https://bundler.example.invalid/v2/11155111/rpc?${"api" + "key"}=${rawQuery}&${bareQuery}`;
    const error = {
      code: -32000,
      message: `denied ${numeric}, ${rawQuery}, ${bareQuery} on chain 11155111`,
      data: { chain: "11155111", echoed: [numeric, rawQuery, bareQuery] },
    };
    const fetch: GlauxFetch = async (_url, init) => {
      const { id } = JSON.parse(init.body) as RpcRequest;
      return { ok: true, status: 200, text: async () => JSON.stringify({ jsonrpc: "2.0", id, error }) };
    };
    for (const [name, value] of [["X-Api-Key", numeric], ["Authorization", `Bearer ${numeric}`]] as const) {
      const client = createGlauxBundlerClient({ url, fetch, headers: { [name]: value } });
      await assert.rejects(client.getSupportedEntryPoints(), fails("rpc", {
        message: "eth_supportedEntryPoints was refused (-32000): denied ****, ****, **** on chain 11155111",
        rpcData: { chain: "11155111", echoed: ["****", "****", "****"] },
      }));
    }
  });

  it("refuses malformed answers", async () => {
    const entryPoints = (reply: Reply) =>
      bundler(() => assert.fail(), {}, { eth_supportedEntryPoints: reply }).client.getSupportedEntryPoints();
    for (const reply of [
      { text: "" }, { text: "not json" }, { text: "[]" }, { text: "null" },
      { json: {} }, { json: { result: [ENTRYPOINT], jsonrpc: "1.0" } }, { json: { result: [ENTRYPOINT], id: 99 } },
      { json: { result: [ENTRYPOINT], id: null } }, { json: { error: "failed" } }, { json: { error: { code: "1" } } },
      { json: { result: [ENTRYPOINT], error: { code: -32500, message: "refused" } } },
      result("0x"), result([1]), result(["0x11"]), result(null),
    ]) {
      await assert.rejects(entryPoints(reply), fails("response"), JSON.stringify(reply));
    }
    const gas = { preVerificationGas: "0x1", verificationGasLimit: "0x2", callGasLimit: "0x3" };
    for (const change of [
      { callGasLimit: 3 }, { callGasLimit: "3" }, { callGasLimit: "0x" }, { callGasLimit: undefined },
      { callGasLimit: `0x1${"0".repeat(32)}` }, { paymasterPostOpGasLimit: "x" },
    ]) {
      const { client } = bundler(() => result({ ...gas, ...change }));
      await assert.rejects(client.estimateUserOperationGas(OPERATION), fails("response"));
    }
    for (const change of [
      { userOpHash: TX_HASH }, { entryPoint: TARGET }, { success: "true" }, { sender: "0x" }, { nonce: "7" },
      { logs: null }, { logs: [{ address: TARGET, topics: ["0x11"], data: "0x" }] }, { receipt: null },
      { receipt: { ...RECEIPT.receipt, transactionHash: "0x11" } }, { reason: 1 },
    ]) {
      const { client } = bundler(() => result({ ...RECEIPT, ...change }));
      await assert.rejects(client.getUserOperationReceipt({ hash: HASH }), fails("response"), JSON.stringify(change));
    }
    await assert.rejects(bundler(() => result("0x11")).client.sendUserOperation(OPERATION), fails("response"));
  });

  it("gives up on a slow answer or a slow body and aborts the request", async () => {
    for (const slow of ["answer", "body"]) {
      let signal: AbortSignal | undefined;
      const never = new Promise<never>(() => undefined);
      const fetch: GlauxFetch = async (_url, init) => {
        signal = init.signal as AbortSignal;
        return slow === "answer" ? never : { ok: true, status: 200, text: () => never };
      };
      const client = createGlauxBundlerClient({ url: URL_WITH_KEY, fetch, timeoutMs: 10 });
      await assert.rejects(client.getSupportedEntryPoints(), fails("timeout", { method: "eth_supportedEntryPoints" }));
      assert.equal(signal?.aborted, true);
    }
  });

  it("limits both streamed and text responses and checks the declared media type", async () => {
    const fetchWith = (reply: (json: string) => ReturnType<GlauxFetch>) =>
      createGlauxBundlerClient({
        url: URL_WITH_KEY, fetch: async (_url, init) => {
          const { id } = JSON.parse(init.body) as RpcRequest;
          return reply(JSON.stringify({ jsonrpc: "2.0", id, result: [ENTRYPOINT] }));
        },
      });
    const json = fetchWith(async (body) => new Response(body, { headers: { "content-type": "application/json; charset=utf-8" } }));
    assert.deepEqual(await json.getSupportedEntryPoints(), [ENTRYPOINT]);
    const html = fetchWith(async (body) => new Response(body, { headers: { "content-type": "text/html" } }));
    await assert.rejects(html.getSupportedEntryPoints(), fails("response"));
    const invalidUtf8 = fetchWith(async (body) => {
      const parsed = JSON.parse(body) as { result: string[] };
      parsed.result.unshift("?");
      const bytes = Buffer.from(JSON.stringify(parsed));
      bytes[bytes.indexOf("?")] = 0xff;
      return new Response(bytes);
    });
    await assert.rejects(invalidUtf8.request({ method: "custom_method" }), {
      name: "GlauxBundlerError", message: /invalid UTF-8/,
    });
    const declared = fetchWith(async (body) => new Response(body, {
      headers: { "content-type": "application/json", "content-length": String(5 * 1024 * 1024) },
    }));
    await assert.rejects(declared.getSupportedEntryPoints(), fails("response"));

    let cancelled = false;
    const streamed = fetchWith(async () => new Response(new ReadableStream({
      start(controller) { controller.enqueue(new Uint8Array(4 * 1024 * 1024 + 1)); },
      cancel() { cancelled = true; },
    })));
    await assert.rejects(streamed.getSupportedEntryPoints(), fails("response"));
    assert.equal(cancelled, true);
    const text = fetchWith(async (body) => ({
      ok: true, status: 200, text: async () => body.replace(ENTRYPOINT, "é".repeat(2 * 1024 * 1024)),
    }));
    await assert.rejects(text.getSupportedEntryPoints(), { name: "GlauxBundlerError", message: /body larger/ });
  });

  it("uses HTTP error status even when the response body stalls or fails", async () => {
    for (const status of [401, 503]) {
      let reads = 0;
      const fetch: GlauxFetch = async () => ({
        ok: false, status, text: async () => {
          reads++;
          return new Promise<never>(() => undefined);
        },
      });
      const client = createGlauxBundlerClient({ url: URL_WITH_KEY, fetch, timeoutMs: 30 });
      await assert.rejects(client.getSupportedEntryPoints(), fails("http", { status }));
      assert.equal(reads, status === 401 ? 1 : 0);
    }
  });

  it("cancels the reader on a body timeout and handles fetch rejection after abort", async () => {
    let cancelled = false;
    let rejectFetch: (error: Error) => void = () => assert.fail();
    const pendingFetch = new Promise<never>((_, reject) => { rejectFetch = reject; });
    const late = createGlauxBundlerClient({ url: URL_WITH_KEY, fetch: () => pendingFetch, timeoutMs: 20 });
    const stream = new ReadableStream<Uint8Array>({ cancel() { cancelled = true; } });
    const streaming = createGlauxBundlerClient({
      url: URL_WITH_KEY, fetch: async () => new Response(stream), timeoutMs: 20,
    });
    await Promise.all([
      assert.rejects(late.getSupportedEntryPoints(), fails("timeout")),
      assert.rejects(streaming.getSupportedEntryPoints(), fails("timeout")),
    ]);
    rejectFetch(new Error("late rejection"));
    assert.equal(cancelled, true);
    assert.equal(stream.locked, false);
  });

  it("polls for a receipt through missing answers and transient failures", async () => {
    const replies: (Reply | Error)[] = [
      result(null), { status: 503, text: "" }, { status: 429, json: { error: { code: -32005, message: "rate limited" } } },
      { status: 408, json: { error: { code: -32000, message: "timeout" } } }, new TypeError("reset"),
      result({ ...RECEIPT, success: false }),
    ];
    const { client, requests } = bundler(() => {
      const reply = replies.shift();
      assert.ok(reply !== undefined);
      if (reply instanceof Error) throw reply;
      return reply;
    });
    const receipt = await client.waitForUserOperationReceipt({ hash: HASH, pollingIntervalMs: 1 });
    // A reverted operation has a receipt: the caller reads `success`.
    assert.equal(receipt.success, false);
    assert.equal(requests.length, 6);
    assert.ok(requests.every(({ method }) => method === "eth_getUserOperationReceipt"));
  });

  it("stops polling at the deadline and at the first lasting failure", async () => {
    const wait = (handler: Handler, timeoutMs = 40) => {
      const { client, requests } = bundler(handler);
      return { requests, receipt: client.waitForUserOperationReceipt({ hash: HASH, timeoutMs, pollingIntervalMs: 5 }) };
    };
    const missing = wait(() => result(null));
    await assert.rejects(missing.receipt, fails("timeout", { cause: undefined }));
    assert.ok(missing.requests.length > 1);
    await assert.rejects(wait(() => ({ status: 500, text: "" })).receipt, (error: unknown) => {
      fails("timeout")(error);
      return (error as Error).cause instanceof GlauxBundlerError;
    });
    for (const [reply, kind] of [
      [{ json: { error: { code: -32601, message: "unknown method" } } }, "rpc"],
      [{ status: 401, text: "" }, "http"],
      [result({}), "response"],
    ] as const) {
      const failed = wait(() => reply, 5_000);
      await assert.rejects(failed.receipt, fails(kind));
      assert.equal(failed.requests.length, 1);
    }
  });

  it("does not return a receipt completed at the monotonic deadline", async (t) => {
    let now = 0;
    t.mock.method(performance, "now", () => now);
    const { client, requests } = bundler(() => {
      now = 100;
      return result(RECEIPT);
    });
    await assert.rejects(client.waitForUserOperationReceipt({ hash: HASH, timeoutMs: 100 }), fails("timeout"));
    assert.equal(requests.length, 1);
  });

  it("isolates concurrent polls and uses the receipt from a later block after a missing result", async () => {
    let firstPoll = true;
    const { client, requests } = bundler(({ params: [hash] }) => {
      if (hash === HASH && firstPoll) {
        firstPoll = false;
        return result(null);
      }
      return result({ ...RECEIPT, userOpHash: hash, receipt: { ...RECEIPT.receipt, blockNumber: "0x11" } });
    });
    const [first, second] = await Promise.all([
      client.waitForUserOperationReceipt({ hash: HASH, pollingIntervalMs: 1 }),
      client.waitForUserOperationReceipt({ hash: TX_HASH, pollingIntervalMs: 1 }),
    ]);
    assert.equal(first.userOpHash, HASH);
    assert.equal(second.userOpHash, TX_HASH);
    assert.equal(first.receipt.blockNumber, 17n);
    assert.equal(new Set(requests.map(({ id }) => id)).size, 3);
    await assert.rejects(
      bundler(() => result(RECEIPT)).client.waitForUserOperationReceipt({ hash: TX_HASH }),
      fails("response"),
    );
  });

  it("checks its options", async () => {
    const valid = { url: URL_WITH_KEY, fetch: (async () => assert.fail()) as GlauxFetch };
    for (const change of [
      { url: "ftp://example.invalid" }, { url: "" }, { fetch: 1 }, { chainId: 0 }, { timeoutMs: 0 }, { timeoutMs: 1.5 },
      { timeoutMs: 2 ** 31 }, { timeoutMs: Infinity }, { timeoutMs: NaN }, { headers: { a: 1 } }, { retries: 3 },
    ]) {
      const options = { ...valid, ...change } as unknown as GlauxBundlerClientOptions;
      assert.throws(() => createGlauxBundlerClient(options), CodecError);
    }
    const { client } = bundler(() => result(null));
    await assert.rejects(client.waitForUserOperationReceipt({ hash: HASH, timeoutMs: 0 }), CodecError);
    await assert.rejects(client.waitForUserOperationReceipt({ hash: HASH, pollingIntervalMs: -1 }), CodecError);
    await assert.rejects(client.waitForUserOperationReceipt({ hash: HASH, pollingIntervalMs: NaN }), CodecError);
    await assert.rejects(client.waitForUserOperationReceipt({ hash: HASH, timeoutMs: Infinity }), CodecError);
  });
});

describe("@glaux-eth/sdk/viem", () => {
  const check = `
    const client = viem.createGlauxBundlerClient({ url: "http://localhost", fetch: async () => { throw new Error("down"); } });
    client.getSupportedEntryPoints().catch((error) => {
      console.log(typeof viem.toGlauxViemSmartAccount, error instanceof viem.GlauxBundlerError, error instanceof sdk.GlauxError);
    });
  `;
  for (const [format, load] of [
    ["module", 'import * as sdk from "@glaux-eth/sdk"; import * as viem from "@glaux-eth/sdk/viem";'],
    ["commonjs", 'const sdk = require("@glaux-eth/sdk"); const viem = require("@glaux-eth/sdk/viem");'],
  ] as const) {
    it(`loads from the built package as ${format}`, () => {
      const run = spawnSync(process.execPath, [`--input-type=${format}`, "-e", load + check], { encoding: "utf8" });
      assert.equal(run.status, 0, run.stderr);
      assert.equal(run.stdout.trim(), "function true true");
    });
  }
});
