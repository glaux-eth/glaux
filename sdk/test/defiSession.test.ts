// SPDX-License-Identifier: MIT

// Expected bytes are built by hand here, and the Solidity sources are read so that a change of a signature, a struct
// order or a preimage in the contract fails these tests. No EVM runs.

import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { test } from "node:test";
import { keccak_256 } from "@noble/hashes/sha3";
import {
  type DefiSessionConfig, type DefiSessionContext, type DefiSessionState, type Hex,
  CodecError, DEFI_SESSION_MAX_PERMISSIONS, DEFI_SESSION_OP_TYPE, DEFI_SESSION_OP_TYPEHASH, DEFI_SESSION_SELECTORS,
  DEFI_SESSION_SIGNATURES, DEFI_SESSION_SIGNATURE_LENGTH, ENTRYPOINT, SECP256K1_HALF_N, SECP256K1_N, SignerError, ZERO_ADDRESS,
  ZERO_WORD, buildDefiSessionModuleInits, bytesToHex, checksumAddress, compute7579BootstrapPolicyHash,
  decodeDefiInstallationWord, defiInstallationSlot, defiSessionDigest, defiSessionKey, defiSessionPermissionKey,
  encodeDefiCreateSessionCalldata, encodeDefiEmergencyFreezeCalldata, encodeDefiInstallHookCalldata,
  encodeDefiInstallValidatorCalldata, encodeDefiInstalledNamespaceCalldata, encodeDefiRevokeSessionCalldata,
  encodeDefiSessionSignature, encodeDefiUnfreezeCalldata, encodeDefiUninstallModuleCalldata,
  encodeDefiUserOpDigestCalldata, hexToBytes, secp256k1AddressFromPrivate, signSecp256k1Raw, uintToBytes,
  utf8ToBytes, validateDefiSessionConfig, validateDefiSessionPermission, verifySecp256k1Raw,
} from "../src/index.js";

const source = (path: string) =>
  readFileSync(new URL(`../../${path}`, import.meta.url), "utf8").replace(/\/\/.*$/gm, "");
const contract = source("src/modules/GlauxDefiSessionValidator.sol");
const packed = (text: string) => text.replace(/\s+/g, "");

const hash = (data: string) => bytesToHex(keccak_256(hexToBytes(data as Hex)));
const textHash = (text: string) => bytesToHex(keccak_256(utf8ToBytes(text)));
const selector = (signature: string) => textHash(signature).slice(0, 10) as Hex;
/** A 32-byte word of an unsigned integer, without `0x`. */
const word = (value: bigint | number) => BigInt(value).toString(16).padStart(64, "0");
/** A left-padded address word, without `0x`. */
const addr = (value: string) => value.slice(2).padStart(64, "0");
/** A right-padded `bytes4` word, without `0x`. */
const b4 = (value: string) => value.slice(2).padEnd(64, "0");
const repeat = (byte: string) => `0x${byte.repeat(20)}` as Hex;

const account = repeat("a1");
const validator = repeat("b2");
const adapter = repeat("c3");
const guardian = repeat("d4");
const router = repeat("e5");
const other = repeat("f6");
const privateKey = uintToBytes(12345n, 32);
const signer = secp256k1AddressFromPrivate(privateKey);
const id = textHash("defi session");
const userOpHash = textHash("fixed domain-test op hash");
const SWAP = selector("swapExactTokensForTokens(uint256,uint256,address[],address,uint256)");
const ROUTE = selector("route(bytes32)");
const NOW = 1_800_000_000;
const UNTIL = NOW + 3600;

const context: DefiSessionContext = { account, validator, adapter, guardian };
const config: DefiSessionConfig = {
  id, signer, validAfter: NOW, validUntil: UNTIL, maxCallValue: 10n ** 18n, maxTotalWei: 15n * 10n ** 17n,
  maxCalls: 4, permissions: [{ target: router, selector: SWAP }, { target: router, selector: ROUTE }],
};
const session: DefiSessionState = {
  namespace: textHash("namespace"), validatorGeneration: 1, hookGeneration: 2, sessionRevision: 3, sessionId: id,
};
const expectedKey = () =>
  hash(`${session.namespace as Hex}${word(1)}${word(2)}${word(3)}${id.slice(2)}`);

// ---------------------------------------------------------------------------------------------------------------
// Parity with the Solidity sources.
// ---------------------------------------------------------------------------------------------------------------

function structFields(name: string): [type: string, name: string][] {
  const body = new RegExp(`struct ${name} \\{([^}]*)\\}`).exec(contract)?.[1];
  assert.ok(body, `struct ${name} is in the contract`);
  return body.split(";").map((f) => f.trim()).filter(Boolean).map((f) => f.split(/\s+/) as [string, string]);
}

function canonicalType(type: string): string {
  const array = type.endsWith("[]") ? "[]" : "";
  const base = type.slice(0, type.length - array.length);
  if (!new RegExp(`struct ${base} \\{`).test(contract)) return type;
  return `(${structFields(base).map(([t]) => canonicalType(t)).join(",")})${array}`;
}

test("function signatures and selectors match the contract declarations", () => {
  for (const [name, signature] of Object.entries(DEFI_SESSION_SIGNATURES)) {
    if (name.startsWith("installed")) {
      assert.match(contract, new RegExp(`mapping\\(address account => bytes32 ns\\) public ${name};`));
    } else {
      const params = new RegExp(`function ${name}\\(([^)]*)\\)`).exec(contract)?.[1];
      assert.notEqual(params, undefined, `${name} is declared`);
      const types = params!.split(",").map((p) => p.trim()).filter(Boolean).map((p) => canonicalType(p.split(/\s+/)[0]!));
      assert.equal(signature, `${name}(${types.join(",")})`);
    }
    assert.equal(DEFI_SESSION_SELECTORS[name as keyof typeof DEFI_SESSION_SELECTORS], selector(signature));
  }
});

test("typehash, preimages, limits and signature layout match the Solidity sources", () => {
  const declared = /OP_TYPEHASH\s*=\s*keccak256\("([^"]+)"\)/.exec(contract)?.[1];
  assert.equal(DEFI_SESSION_OP_TYPE, declared);
  assert.equal(DEFI_SESSION_OP_TYPEHASH, textHash(declared!));
  const flat = packed(contract);
  for (const preimage of [
    "keccak256(abi.encode(OP_TYPEHASH,address(this),block.chainid,key,userOpHash))",
    "keccak256(abi.encode(ns,install.validatorGeneration,install.hookGeneration,install.sessionRevision,id))",
    "keccak256(abi.encode(key,target,selector))",
    "sig.length!=96",
    `MAX_PERMISSIONS=${DEFI_SESSION_MAX_PERMISSIONS};`,
    "if(data.length!=33)revertInvalidConfig();",
  ]) {
    assert.ok(flat.includes(preimage), preimage);
  }
  assert.ok(packed(source("src/lib/GlauxDigest.sol")).includes('abi.encodePacked(hex"1900",account,structHash)'));
  assert.ok(packed(source("test/modules/GlauxDefiSessionValidator.t.sol"))
    .includes("abi.encodePacked(address(defi),ns,generation,id,r,vs)"));
});

test("the storage layout assumed by the installation reader matches the contract", () => {
  assert.equal(/mapping\([^;]*?\b(\w+);/.exec(contract)?.[1], "installations");
  assert.deepEqual(structFields("Installation"), [
    ["uint64", "validatorGeneration"], ["uint64", "hookGeneration"], ["uint64", "sessionRevision"], ["bool", "frozen"],
    ["address", "guardian"], ["bytes32", "validatorRoute"], ["bytes32", "hookRoute"],
  ]);
});

// ---------------------------------------------------------------------------------------------------------------
// Calldata.
// ---------------------------------------------------------------------------------------------------------------

test("createSession calldata follows the field order of SessionConfig, with budgets and the allowlist", () => {
  const values: Record<string, string> = {
    id: id.slice(2), signer: addr(signer), validAfter: word(NOW), validUntil: word(UNTIL),
    maxCallValue: word(10n ** 18n), maxTotalWei: word(15n * 10n ** 17n), maxCalls: word(4), sponsor: addr(ZERO_ADDRESS),
  };
  const fields = structFields("SessionConfig");
  values.permissions = word(fields.length * 32);
  assert.deepEqual(structFields("Permission"), [["address", "target"], ["bytes4", "selector"]]);
  const head = fields.map(([, name]) => values[name]).join("");
  const list = `${word(2)}${addr(router)}${b4(SWAP)}${addr(router)}${b4(ROUTE)}`;
  assert.equal(
    encodeDefiCreateSessionCalldata(config, context),
    `${selector(DEFI_SESSION_SIGNATURES.createSession)}${word(32)}${head}${list}`,
  );
});

test("createSession carries a sponsor, accepts checksummed addresses and byte selectors", () => {
  const sponsored = encodeDefiCreateSessionCalldata({ ...config, sponsor: other }, context);
  assert.equal(sponsored.slice(10 + 64 * 8, 10 + 64 * 9), addr(other));
  const same = encodeDefiCreateSessionCalldata(
    {
      ...config, signer: checksumAddress(signer) as Hex,
      permissions: [{ target: router, selector: hexToBytes(SWAP) }, { target: router, selector: ROUTE }],
    },
    { ...context, now: UNTIL - 1 },
  );
  assert.equal(same, encodeDefiCreateSessionCalldata(config, context));
});

test("revoke, freeze, unfreeze and view calldata", () => {
  assert.equal(encodeDefiRevokeSessionCalldata(id), `${selector("revokeSession(bytes32)")}${id.slice(2)}`);
  assert.equal(encodeDefiEmergencyFreezeCalldata(account), `${selector("emergencyFreeze(address)")}${addr(account)}`);
  assert.equal(encodeDefiUnfreezeCalldata(), selector("unfreeze()"));
  assert.equal(
    encodeDefiUserOpDigestCalldata(account, id, userOpHash),
    `${selector("userOpDigest(address,bytes32,bytes32)")}${addr(account)}${id.slice(2)}${userOpHash.slice(2)}`,
  );
  assert.equal(
    encodeDefiInstalledNamespaceCalldata(1, account), `${selector("installedValidatorNs(address)")}${addr(account)}`,
  );
  assert.equal(
    encodeDefiInstalledNamespaceCalldata(4, account), `${selector("installedHookNs(address)")}${addr(account)}`,
  );
  assert.throws(() => encodeDefiRevokeSessionCalldata(ZERO_WORD), CodecError);
  assert.throws(() => encodeDefiRevokeSessionCalldata("0x01"), CodecError);
  assert.throws(() => encodeDefiEmergencyFreezeCalldata(ZERO_ADDRESS), CodecError);
  assert.throws(() => encodeDefiUserOpDigestCalldata(account, id, "0x"), CodecError);
  assert.throws(() => encodeDefiInstalledNamespaceCalldata(2 as 1, account), CodecError);
});

test("install, uninstall and bootstrap data of both module types", () => {
  const install = selector("installModule(uint256,address,bytes)");
  assert.equal(
    encodeDefiInstallValidatorCalldata(validator),
    `${install}${word(1)}${addr(validator)}${word(96)}${word(1)}${"01".padEnd(64, "0")}`,
  );
  const hookData = `04${addr(guardian)}`;
  assert.equal(
    encodeDefiInstallHookCalldata(validator, guardian, account),
    `${install}${word(4)}${addr(validator)}${word(96)}${word(33)}${hookData.padEnd(128, "0")}`,
  );
  const uninstall = selector("uninstallModule(uint256,address,bytes)");
  for (const type of [1, 4] as const) {
    assert.equal(
      encodeDefiUninstallModuleCalldata(validator, type),
      `${uninstall}${word(type)}${addr(validator)}${word(96)}${word(1)}${`0${type}`.padEnd(64, "0")}`,
    );
  }
  const codeHash = textHash("code");
  const inits = buildDefiSessionModuleInits({ account, validator, codeHash, guardian });
  assert.deepEqual(inits, [
    { typeId: 1, module: validator, codeHash, initData: "0x01" },
    { typeId: 4, module: validator, codeHash, initData: `0x${hookData}` },
  ]);
  assert.match(compute7579BootstrapPolicyHash(ZERO_WORD, inits), /^0x[0-9a-f]{64}$/);

  for (const bad of [ZERO_ADDRESS, account]) {
    assert.throws(() => encodeDefiInstallHookCalldata(validator, bad, account), CodecError);
    assert.throws(() => buildDefiSessionModuleInits({ account, validator, codeHash, guardian: bad }), CodecError);
  }
  assert.throws(() => buildDefiSessionModuleInits({ account, validator, codeHash: ZERO_WORD, guardian }), CodecError);
  assert.throws(
    () => encodeDefiInstallHookCalldata(checksumAddress(account) as Hex, guardian, account),
    /validator must not be the account/,
  );
  assert.throws(() => buildDefiSessionModuleInits({ account, validator: account, codeHash, guardian }), /validator must not be the account/);
  assert.throws(() => encodeDefiInstallValidatorCalldata(ZERO_ADDRESS), CodecError);
  assert.throws(() => encodeDefiUninstallModuleCalldata(validator, 3 as 4), CodecError);
});

// ---------------------------------------------------------------------------------------------------------------
// Keys, digest and signature.
// ---------------------------------------------------------------------------------------------------------------

test("session key, permission key and installation slot preimages", () => {
  assert.equal(defiSessionKey(session), expectedKey());
  assert.equal(
    defiSessionPermissionKey(expectedKey(), router, ROUTE),
    hash(`${expectedKey()}${addr(router)}${b4(ROUTE)}`),
  );
  const namespace = session.namespace as Hex;
  const outer = hash(`${namespace}${word(0)}`);
  assert.equal(defiInstallationSlot(namespace, account), hash(`0x${addr(account)}${outer.slice(2)}`));
});

test("the installation word unpacks from the low bits up", () => {
  const packedWord = (frozen: bigint) => `0x${word((frozen << 192n) | (3n << 128n) | (2n << 64n) | 1n)}` as Hex;
  assert.deepEqual(decodeDefiInstallationWord(packedWord(0n)), {
    validatorGeneration: 1n, hookGeneration: 2n, sessionRevision: 3n, frozen: false,
  });
  assert.equal(decodeDefiInstallationWord(packedWord(1n)).frozen, true);
  assert.throws(() => decodeDefiInstallationWord(packedWord(2n)), CodecError);
  assert.throws(() => decodeDefiInstallationWord("0x01"), CodecError);
});

test("the digest is the account-bound 0x1900 envelope of the contract, not EIP-712", () => {
  const params = { chainId: 31337, account, validator, session, userOpHash };
  const structHash = hash(
    `${textHash(DEFI_SESSION_OP_TYPE)}${addr(validator)}${word(31337)}${expectedKey().slice(2)}${userOpHash.slice(2)}`,
  );
  const digest = defiSessionDigest(params);
  assert.equal(digest, hash(`0x1900${account.slice(2)}${structHash.slice(2)}`));
  assert.notEqual(digest, hash(`0x1901${account.slice(2)}${structHash.slice(2)}`));

  for (const changed of [
    { ...params, chainId: 1 }, { ...params, account: other }, { ...params, validator: other },
    { ...params, userOpHash: id },
    ...Object.entries({
      namespace: id, validatorGeneration: 9, hookGeneration: 9, sessionRevision: 9, sessionId: userOpHash,
    }).map(([field, value]) => ({ ...params, session: { ...session, [field]: value } })),
  ]) {
    assert.notEqual(defiSessionDigest(changed), digest);
  }
});

test("the digest and the key refuse incomplete state", () => {
  const params = { chainId: 31337, account, validator, session, userOpHash };
  const malformed = [
    { chainId: 0 }, { account: ZERO_ADDRESS }, { validator: "0x12" as Hex }, { userOpHash: "0x" as Hex },
  ];
  for (const changes of malformed) {
    assert.throws(() => defiSessionDigest({ ...params, ...changes }), CodecError);
  }
  for (const changes of [
    { namespace: ZERO_WORD }, { sessionId: ZERO_WORD }, { validatorGeneration: 0 }, { hookGeneration: 0 },
    { sessionRevision: 0 }, { sessionRevision: 1n << 64n },
  ]) {
    assert.throws(() => defiSessionKey({ ...session, ...changes }), CodecError);
  }
});

test("the signature envelope is validator, namespace, generation, id, r and vs", () => {
  const digest = defiSessionDigest({ chainId: 31337, account, validator, session, userOpHash });
  const { r, s: vs } = signSecp256k1Raw(digest, privateKey);
  const signature = encodeDefiSessionSignature({ validator, session, r, vs });
  const namespace = (session.namespace as Hex).slice(2);
  assert.equal(
    signature, `${validator}${namespace}0000000000000001${id.slice(2)}${(r as Hex).slice(2)}${(vs as Hex).slice(2)}`,
  );
  assert.equal(hexToBytes(signature).length, DEFI_SESSION_SIGNATURE_LENGTH);
  assert.equal(hexToBytes(signature).length - 60, 96); // what the adapter hands the validator
  assert.equal(verifySecp256k1Raw(signer, digest, r, vs), true);
});

test("the signature envelope checks compact scalar bounds for both parity values", () => {
  const { r, s: vs } = signSecp256k1Raw(userOpHash, privateKey);
  const valid = { validator, session, r, vs };
  for (const changes of [{ r: ZERO_WORD }, { r: `0x${word(SECP256K1_N)}` as Hex }]) {
    assert.throws(() => encodeDefiSessionSignature({ ...valid, ...changes }), SignerError);
  }
  for (const parityBit of [0n, 1n << 255n]) {
    const lowS = `0x${word(parityBit | SECP256K1_HALF_N)}` as Hex;
    const highS = `0x${word(parityBit | (SECP256K1_HALF_N + 1n))}` as Hex;
    const zeroS = `0x${word(parityBit)}` as Hex;
    assert.ok(encodeDefiSessionSignature({ ...valid, vs: lowS }).endsWith(lowS.slice(2)));
    assert.throws(() => encodeDefiSessionSignature({ ...valid, vs: highS }), SignerError);
    assert.throws(() => encodeDefiSessionSignature({ ...valid, vs: zeroS }), SignerError);
  }
  for (const changes of [{ r: "0x01" as Hex }, { vs: new Uint8Array(33) }, { validator: ZERO_ADDRESS }]) {
    assert.throws(() => encodeDefiSessionSignature({ ...valid, ...changes }), CodecError);
  }
});

// ---------------------------------------------------------------------------------------------------------------
// Preflight.
// ---------------------------------------------------------------------------------------------------------------

function refused(changes: object, message: RegExp, contextChanges: object = {}) {
  const bad = { ...config, ...changes } as DefiSessionConfig;
  const badContext = { ...context, ...contextChanges } as DefiSessionContext;
  for (const run of [validateDefiSessionConfig, encodeDefiCreateSessionCalldata]) {
    assert.throws(() => run(bad, badContext), (error) => error instanceof CodecError && message.test(error.message));
  }
}

test("preflight refuses forbidden targets and selectors, alone and in a config", () => {
  const cases: [target: string, selector: string, message: RegExp][] = [
    [account, ROUTE, /must not be the account/],
    [validator, ROUTE, /must not be the validator/],
    [adapter, ROUTE, /must not be the adapter/],
    [ENTRYPOINT, ROUTE, /must not be the EntryPoint/],
    [ZERO_ADDRESS, ROUTE, /target must be nonzero/],
    ["0x1234", ROUTE, /target must be 0x/],
    [router.slice(2), ROUTE, /target must be 0x/],
    [`0xAb${"ab".repeat(19)}`, ROUTE, /checksum/],
    [router, "0x00000000", /selector must be nonzero/],
    [router, selector("onInstall(bytes)"), /lifecycle/],
    [router, selector("onUninstall(bytes)"), /lifecycle/],
    [router, selector("setInstallContext(address,bytes32,uint64)"), /lifecycle/],
    [router, "0x123456", /4 bytes/],
    [router, "0x1234567890", /4 bytes/],
    [router, "0xZZZZZZZZ", /lowercase hex/],
  ];
  for (const [target, sel, message] of cases) {
    const permission = { target: target as Hex, selector: sel as Hex };
    assert.throws(() => validateDefiSessionPermission(permission, { account, validator, adapter }), message);
    refused({ permissions: [config.permissions[0], permission] }, message);
  }
  assert.deepEqual(
    validateDefiSessionPermission({ target: router, selector: ROUTE }, { account, validator, adapter }),
    { target: router, selector: ROUTE },
  );
});

test("preflight refuses budgets, windows and identities that must not be signed", () => {
  refused({ maxCallValue: 11n, maxTotalWei: 10n }, /maxCallValue must not exceed/);
  refused({ validUntil: NOW }, /later than validAfter/);
  refused({ validUntil: NOW - 1 }, /later than validAfter/);
  refused({}, /has passed/, { now: UNTIL });
  refused({ maxCalls: 0 }, /maxCalls must be nonzero/);
  refused({ maxCalls: 2 ** 32 }, /uint32/);
  refused({ validAfter: -1 }, /uint48/);
  refused({ validAfter: 2 ** 48 }, /uint48/);
  refused({ validUntil: 2 ** 48 }, /uint48/);
  refused({ maxTotalWei: 1n << 128n }, /uint128/);
  refused({ maxCallValue: 1.5 }, /bigint or a safe integer/);
  refused({ maxTotalWei: "10" }, /bigint or a safe integer/);
  refused({ id: ZERO_WORD }, /id must be nonzero/);
  refused({ id: "0x01" }, /32 bytes/);
  refused({ signer: ZERO_ADDRESS }, /signer must be nonzero/);
  refused({ signer: guardian }, /signer must not be the guardian/);
  refused({ signer: "0xnothex" }, /signer must be 0x/);
  refused({ sponsor: "0x12" }, /sponsor/);
  refused({ maxTotalwei: 1n }, /not a field/);
});

test("preflight refuses empty, oversized, duplicate and malformed allowlists", () => {
  refused({ permissions: [] }, /must not be empty/);
  refused({ permissions: [config.permissions[0], config.permissions[0]] }, /duplicate/);
  refused({ permissions: {} }, /must be an array/);
  refused({ permissions: [{ target: router }] }, /selector/);
  const many = (length: number) =>
    Array.from({ length }, (_, i) => ({ target: router, selector: bytesToHex(uintToBytes(i + 1, 4)) }));
  refused({ permissions: many(DEFI_SESSION_MAX_PERMISSIONS + 1) }, /at most 32/);
  assert.equal(validateDefiSessionConfig({ ...config, permissions: many(32) }, context).permissions.length, 32);
});

test("preflight refuses an incomplete or inconsistent context", () => {
  for (const field of ["account", "validator", "adapter", "guardian"]) {
    refused({}, new RegExp(field), { [field]: undefined });
    refused({}, new RegExp(field), { [field]: ZERO_ADDRESS });
  }
  refused({}, /account must differ/, { validator: account });
  refused({}, /account must differ/, { adapter: account });
  refused({}, /guardian must not be the account/, { guardian: account });
});

test("preflight accepts the boundaries and returns the canonical form", () => {
  const maxTime = 2 ** 48 - 1;
  const checked = validateDefiSessionConfig(
    {
      ...config, validAfter: maxTime - 1, validUntil: maxTime, maxCallValue: 5, maxTotalWei: 5,
      permissions: [{ target: router, selector: ROUTE }, { target: other, selector: ROUTE }],
    },
    context,
  );
  assert.equal(checked.sponsor, ZERO_ADDRESS);
  assert.equal(checked.validAfter, BigInt(maxTime - 1));
  assert.equal(checked.validUntil, BigInt(maxTime));
  assert.equal(checked.maxCallValue, checked.maxTotalWei);
  assert.equal(checked.permissions.length, 2);
  assert.ok(Object.isFrozen(checked) && Object.isFrozen(checked.permissions));
});
