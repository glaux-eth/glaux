// SPDX-License-Identifier: MIT

import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { test } from "node:test";
import { secp256k1 } from "@noble/curves/secp256k1";
import { keccak_256 } from "@noble/hashes/sha3";
import {
  type Address, type Hex, type PlanStealthReceiveSweepParams,
  ANCHORED, LOCK, MODE_PQ, UPGRADED, ZERO_ADDRESS, ZERO_WORD,
  CodecError, ERC5564_ANNOUNCE_SELECTOR, ERC6538_REGISTER_KEYS_SELECTOR,
  buildClearStealthMetaAddressCall, bytesToHex, encodeClearStealthMetaAddressCalldata,
  encodeErc5564AnnounceCall, encodeErc6538RegisterKeysCall, glauxCloneRuntimeCode,
  hexToBytes, parseStealthMetaAddress, planStealthReceiveSweep, utf8ToBytes,
} from "../src/index.js";

const SOURCE: Address = `0x${"11".repeat(20)}`;
const VAULT: Address = `0x${"22".repeat(20)}`;
const TOKEN: Address = `0x${"33".repeat(20)}`;
const IMPLEMENTATION: Address = `0x${"44".repeat(20)}`;
const ANCHOR: Address = `0x${"55".repeat(20)}`;
const IMPLEMENTATION_CODE = "0x6000";
const CLONE = glauxCloneRuntimeCode(IMPLEMENTATION);
const SPENDING = bytesToHex(secp256k1.Point.BASE.toBytes(true));
const VIEWING = bytesToHex(secp256k1.Point.BASE.double().toBytes(true));
const META: Hex = `${SPENDING}${VIEWING.slice(2)}`;
const HYBRID: Hex = `${META}${"11".repeat(1184)}`;

const word = (value: bigint) => value.toString(16).padStart(64, "0");
const state = (value: bigint): Hex => `0x${word(value)}`;
const sigHash = (signature: string) => bytesToHex(keccak_256(utf8ToBytes(signature))).slice(0, 10);

test("ERC-6538 encodes registerKeys with the correct selector, bytes offset and padding", () => {
  assert.equal(sigHash("registerKeys(uint256,bytes)"), "0x042c7aa3");
  assert.equal(ERC6538_REGISTER_KEYS_SELECTOR, "0x042c7aa3");
  assert.deepEqual(encodeErc6538RegisterKeysCall(1, `st:eth:${META}`), {
    target: "0x6538e6bf4b0ebd30a8ea093027ac2422ce5d6538",
    value: 0n,
    data: `0x042c7aa3${word(1n)}${word(64n)}${word(66n)}${META.slice(2)}${"00".repeat(30)}`,
  });
  assert.deepEqual(encodeErc6538RegisterKeysCall(3n, HYBRID, TOKEN), {
    target: TOKEN, value: 0n,
    data: `0x042c7aa3${word(3n)}${word(64n)}${word(1250n)}${HYBRID.slice(2)}${"00".repeat(30)}`,
  });
  assert.throws(() => encodeErc6538RegisterKeysCall(0, META), CodecError);
  assert.throws(() => encodeErc6538RegisterKeysCall(1, "0x1234"), /66 bytes/);
});

test("ERC-6538 explicitly clears a scheme with canonical empty registerKeys calldata", () => {
  const expected = `0x042c7aa3${word(3n)}${word(64n)}${word(0n)}`;
  const data = encodeClearStealthMetaAddressCalldata(3n);
  assert.equal(data, expected);
  assert.equal(hexToBytes(data).length, 100);
  const call = buildClearStealthMetaAddressCall(3);
  assert.deepEqual(call, {
    target: "0x6538e6bf4b0ebd30a8ea093027ac2422ce5d6538", value: 0n, data: expected,
  });
  assert.ok(Object.isFrozen(call));
  assert.deepEqual(buildClearStealthMetaAddressCall(3n, TOKEN), { target: TOKEN, value: 0n, data: expected });
});

test("ERC-6538 clearing requires a positive uint256 scheme ID", () => {
  const invalidSchemes = [
    0, -1, 0n, -1n, 1.5, NaN, Infinity, Number.MAX_SAFE_INTEGER + 1,
    true as unknown as number, "3" as unknown as number,
    null as unknown as number, undefined as unknown as number, 1n << 256n,
  ];
  for (const schemeId of invalidSchemes) {
    const input = `${typeof schemeId} ${String(schemeId)}`;
    assert.throws(() => encodeClearStealthMetaAddressCalldata(schemeId), CodecError, `encode ${input}`);
    assert.throws(() => buildClearStealthMetaAddressCall(schemeId), CodecError, `build ${input}`);
  }
  const max = (1n << 256n) - 1n;
  assert.equal(encodeClearStealthMetaAddressCalldata(max), `0x042c7aa3${word(max)}${word(64n)}${word(0n)}`);
});

test("ERC-6538 clearing rejects invalid registries", () => {
  const invalidRegistries = [
    [ZERO_ADDRESS, /zero address/],
    ["0x0000000000000000000000000000000000000005", /precompile/],
    ["0xfffffffffffffffffffffffffffffffffffffffe", /EIP-7708/],
    ["0x6538e6bf4B0eBd30A8Ea093027Ac2422ce5d6538", /EIP-55 checksum/],
    ["0x6538e6bf4b0ebd30a8ea093027ac2422ce5d653g", /40 hex digits/],
  ] as const;
  for (const [registry, error] of invalidRegistries) {
    assert.throws(() => buildClearStealthMetaAddressCall(3, registry), error, registry);
  }
});

test("ERC-6538 registration rejects empty meta-addresses even for unknown schemes", () => {
  for (const schemeId of [1n, 3n, 42n]) {
    for (const input of ["0x", "st:eth:0x", new Uint8Array(0)]) {
      assert.throws(() => encodeErc6538RegisterKeysCall(schemeId, input), /stealthMetaAddress must not be empty/);
    }
  }
});

// erc8441-ts's viem ABI oracle for the Kohaku payment, pinned at 1443698cb0af771d6658a323dfaa90f8eb15d50d.
// https://github.com/siriusthemaster/erc8441-ts/blob/1443698cb0af771d6658a323dfaa90f8eb15d50d/tests/vectors/abi-oracle.json
test("ERC-6538 scheme 3 registration matches the 1380-byte erc8441-ts ABI vector", () => {
  const metaAddress = (
    "0x03f324133f92f203537cd7f9c4f1cf1078020159111a18457809ce3c11950d87eb03049ba937bb735e69dd91f7eb9a031416993e2464a630" +
    "6068304b77cf802676fa5d1a87b4010f29d59d356671792b82d0e4cdb8b382d0591f95bb64f8a913bd01142709984feb22150b745ef3a8e6" +
    "66272d188f9dc254bd709905665834599ec37054a9c9ae667593f6e047b48252674139e4707564d773735a7112702932120bf78881bb9241" +
    "5c6b4827187180da3a6b653502e54283c336e5d366375c4ebd185e83020a1cd0167d646e391555007513b6f97cf3ec5c49945cb2084c73d3" +
    "1641c29b2117c2e4dc7c06263a74e0ba413a1d9a57c528f86ed2f5627a326051cb7a93f08db296a2be7b7b1d21c5e87320f89baf5797231e" +
    "155ce97116305253f138a0900c881012698238a73887b6e910a961a0829e2a073083b2ca0337e2e888e69aaef5cace3d9290d1955949d258" +
    "28332b10275424580a177c193879c83912862336454eb54b22518e3aaa6c9f437954e039f2e070148a693c5b7a1906348d6643c8f3b8bcd7" +
    "9cf6d0479328aad2a54a763946cd614e939a4c82327e0149c166b77df846b2130b8ab6a0b57e3b60d8a471b0c91e5d692bf974204b2b847c" +
    "c508877cb6646b8d9ff388daea5b3d8cc60e296a7b835ee527adf0a43aedf140586a69f2807e5a06cb57316eeef23aa3c8575f10435e0c36" +
    "d8377657b461722b0a041a73ec785249345397a2707fc8a36e89bf4cbb5764779d77c137add57fdb0949f0626cf88b7add961a545c8204bc" +
    "143d4394f6f58a72668a2345776fe6c4a0b925bcc4638f724bd60c3ed1e22996f65c9023009ea196d9958881b04d36564e594b6bbc405b16" +
    "95c8cee484e5ab2e682bb7d471172e143ed212967d4660a75a24eb2c499204415ef1ba4143163892ad3cc523a5602478f13625658b40a8c9" +
    "d7f8ac158240b132be1ae9414b8a8cd64a226d3040de4152c2427eba2287e0488357eab206a5cd45d07351c73333d7624205854ac901a87b" +
    "cafc58b25be04a9b97428d363949d6bb8fe822ee00b7fca7bb26e1a1e0ca646b5a244010444cc000c2e77b2873393197bdbb09aea1332c8c" +
    "47083ebb32921a353df6c0a9a6bc75006a9e5581d55939a4932d4eb7231dbc1f70036c5820bca39656e0f6318485a84a91a60b14b9a14721" +
    "dc957cb0a6235b8825c6869ed1b9ab343a793c63cdcf91c37124890ff12c43893dbab957394865c8947a294a3e7350ae1c755f5042ab894b" +
    "61d12a3e296ab40c047111a0c3b0ac940ce27f619b6c4b814b8054661cfa17a76220ded170ee56b7b7f5b8361969ccd070a691a163fb1610" +
    "266b184cc09ac69670475091f82d43333594e4b3e95a10bf09358ef22ef75a038391bd9a2514c2f868f9dbc54a2c588659761b213e1b7611" +
    "6c4a54b7c16058377d84f57c92676336b20c167240d3b0556e5832762b2570628f79b0ac553821b7640b7c2c7ac32b43528a3061e2c897a1" +
    "c7e17896c53007f0ac18f159020da2564e18b8cc7c5d8c86c3adb62f015b6d3c413a89f50b4677a9504781d4b59e5da74789a320740781c0" +
    "3815f5268700c6a4449c2ce0e57cbc52bda66c44896a2791f3451317cea8d5751276b3f9c29daa13c046e06b89946aa43549cde9939c0aa1" +
    "aeba0557c5ab8dc18c2673226dcbb8263704641b0155ea1e2154678d1146b196181b371e7f21a8b0579ded58736ed9981c140e07a7592a88" +
    "50b8b81c7a6d5ddc6fe0424eab6412b12fd2"
  );
  const { data } = encodeErc6538RegisterKeysCall(3, metaAddress);
  const calldata = hexToBytes(data);
  assert.equal(hexToBytes(metaAddress).length, 1250);
  assert.equal(calldata.length, 1380);
  assert.equal(createHash("sha256").update(calldata).digest("hex"),
    "e839cae9c92209826fc29aa29effb60f9d43693b4f43633eb08801d4949458fc");
});

// erc8441-ts's copy of ERC-8441 V3-08a (ephemeral key and native metadata) and V3-13 (address).
// https://github.com/siriusthemaster/erc8441-ts/blob/1443698cb0af771d6658a323dfaa90f8eb15d50d/tests/vectors/section-2.json
test("ERC-5564 scheme 3 announcement round-trips the 57-byte native payment metadata vector", () => {
  const ephemeral = (
    "0x02466d7fcae563e5cb09a0d1870bb580344804617879a14949cf22285f1bae3f270385e8044d17e2b96b3f50ed28c2502216322ac33f69d2" +
    "ce34f0a11e9b3de339aebe98283a6010a34bdc98b0e5bbe142a38575da305066331d8d11d161f512b4b56b60fd049dfee3771473253a0310" +
    "cd842c71cb7734474bfbdbbadd2b9b87c37804d8558b00d77b1f79f0fd2c94552a8d3b19fdd6a5511c4ebeea40aa839a489aec636b510bf5" +
    "1bf3782f24f53f752ee2db9fb4964e8379d0fa70603cb8c2c7293bc35a56b818257b65fbe6b2c98178b61d7ceb58c7e1a9100650a945c739" +
    "e3603c188ba3c179823950c6d874d7fc8f8ddb7a9ee941f4a78a0f8a1eae080d4d77893aaefb0db452659b0275d171736390a1b23661c690" +
    "58869a8c4d0bb46d1655858162012a057c7c067fd035d47d5d627e3cd27cd3ca021a34f8db6695c7e581ece67d898482d509e4df61dce5bb" +
    "dfaac89465a9209c547b4263e9155940f8fcb1da3a4a7d25df2969f31644741a8c6fe8065d5f176214a4db8fe76bf41869b0f22e1f5cf5c3" +
    "4a5067b1d9f39f3ab4b0b9f6330d7cf6ec7477b53d9223fa70e4c680d49b32883d92b50c53cf9e61915437cf57eca49d6bbc88c64ccb222d" +
    "4f20227cccd4f7e7c21f95ce74d6ab5dece17f600ad1715248648e4d1af6fe41a02023eb5cff871ec654756b7d156e601e82827e17dd0fe4" +
    "f5357136120a810506a40f28a0b860c3ce75bf7796653327939b507043ab8be0175a9b312319818063ac40302eb42452da0b1cb9e3c2e43c" +
    "49d740a03ac1b9057fb44eff830d548d12585f50dbaf7404c2dfa7f4403db8b7cee65df528f575c7f552d0632553fc6c90a3b09c11144923" +
    "92c165e9b1b0a10e9556c72cde2bb23df6da784521249eec542012ec33599b97b95ff5234158a6d553b3bbae9704e630d64a66d658f74f27" +
    "c8c30237e87686fb04551bb128d917305173e2788883352a0216fd8d0035d748c9b42a600073adba73f851bb5eca287ad325a3a356176986" +
    "8c56e6d84fb661ed5a41649342ea342f82be528fd9bb4f492452c0a9426ed8677113ec6f1cac51233f0520425c3b27acfaa0d25a07bc2ca0" +
    "1115c90432ed14a1f4dda693c6e704a16bece8972d8218b62cec4f255058988b224d86f2bde4b221a3c672cb744ca8f9158a4e5c97d0c56a" +
    "f5dfc1c5f0191f64cb6d7ab86b14432eceb5a3ed77a8d3ea651a07c9a0cf95e631f41c2ab29191f66dd9a73271f47a455999c5fc8391550b" +
    "bb346ca1bcad598a32a50cb52281156874f36de9d8ea5860d99703ea3f4907c640b47a75a285b4347845cd6c94407995f569fd8a4b12461d" +
    "8236e4015ae000e2acaf2bd9f8d28377ec0d9e4cae714c481c5abae37448b3f84a291b84b4213c8fe1f6e0fdfa1a6d1a52c974f795c5947f" +
    "667a8dbe162983ec0c71c0f0237e6ed8bcb7ac9e4c73b5a1ed85fd5e0fa2810c842d484d6f9dfcc8472f05683d9d1144ef6c36294bd06a01" +
    "9efec202fc46288eba2ade82aa3363faf32b9b027c75a7d615845cf2ec538141f1746009737600f697cc8d90c80c1e19f1ab2c08646c0e39" +
    "58"
  ) as Hex;
  const amountWei = 10n ** 18n;
  const metadata: Hex = `0x02${"ee".repeat(4)}${"ee".repeat(20)}${word(amountWei)}`;
  const { data } = encodeErc5564AnnounceCall(3, "0x1c41f46a98415cd7d6db5d3dc110f658ab04ef22", ephemeral, metadata);
  const calldata = Buffer.from(data.slice(2), "hex");
  // The full calldata digest was generated with cast calldata.
  assert.equal(createHash("sha256").update(calldata).digest("hex"),
    "e2bd6f88b8a8854e8e02e5d33ac4e542ebb517640f915051b66875c4eac761e8");

  const args = calldata.subarray(4);
  const readWord = (offset: number) => BigInt(`0x${args.subarray(offset, offset + 32).toString("hex")}`);
  const metadataOffset = Number(readWord(96));
  const metadataLength = Number(readWord(metadataOffset));
  const decoded = args.subarray(metadataOffset + 32, metadataOffset + 32 + metadataLength);
  assert.equal(decoded.length, 57);
  assert.equal(bytesToHex(decoded),
    "0x02eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee0000000000000000000000000000000000000000000000000de0b6b3a7640000");
  assert.equal(decoded[0], 0x02);
  assert.equal(bytesToHex(decoded.subarray(1, 5)), "0xeeeeeeee");
  assert.equal(bytesToHex(decoded.subarray(5, 25)), "0xeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee");
  assert.equal(BigInt(bytesToHex(decoded.subarray(25))), amountWei);
});

test("ERC-5564 encodes announce with the correct selector and two independent dynamic offsets", () => {
  assert.equal(sigHash("announce(uint256,address,bytes,bytes)"), "0x4d1f9583");
  assert.equal(ERC5564_ANNOUNCE_SELECTOR, "0x4d1f9583");
  assert.deepEqual(encodeErc5564AnnounceCall(1, SOURCE, hexToBytes(SPENDING), "0xaabb"), {
    target: "0x55649e01b5df198d18d95b5cc5051630cfd45564",
    value: 0n,
    data: `0x4d1f9583${word(1n)}${SOURCE.slice(2).padStart(64, "0")}${word(128n)}${word(224n)}` +
      `${word(33n)}${SPENDING.slice(2)}${"00".repeat(31)}${word(2n)}aabb${"00".repeat(30)}`,
  });
  const ephemeral: Hex = `${SPENDING}${"11".repeat(1088)}`;
  assert.deepEqual(encodeErc5564AnnounceCall(3, SOURCE, ephemeral, "0x00", ANCHOR), {
    target: ANCHOR, value: 0n,
    data: `0x4d1f9583${word(3n)}${SOURCE.slice(2).padStart(64, "0")}${word(128n)}${word(1312n)}` +
      `${word(1121n)}${ephemeral.slice(2)}${"00".repeat(31)}${word(1n)}${"00".repeat(32)}`,
  });
  assert.throws(() => encodeErc5564AnnounceCall(0, SOURCE, SPENDING, "0xaa"), CodecError);
  assert.throws(() => encodeErc5564AnnounceCall(1, ZERO_ADDRESS, SPENDING, "0xaa"), /zero address/);
  assert.throws(() => encodeErc5564AnnounceCall(1, SOURCE, "0x", "0xaa"), /ephemeralPubKey/);
  assert.throws(() => encodeErc5564AnnounceCall(1, SOURCE, SPENDING, "0x"), /view tag/);
});

test("announcements validate compressed points and the exact hybrid ciphertext length", () => {
  const announce = (scheme: bigint, key: Hex | Uint8Array) => encodeErc5564AnnounceCall(scheme, SOURCE, key, "0xaa");
  const offCurve: Hex = `0x02${"00".repeat(32)}`;
  const ciphertext = "ab".repeat(1088);
  const hybrid: Hex = `${SPENDING}${ciphertext}`;
  assert.throws(() => announce(1n, secp256k1.Point.BASE.toBytes(false)), CodecError);
  assert.throws(() => announce(1n, `0x00${SPENDING.slice(4)}`), CodecError);
  assert.throws(() => announce(1n, `0x01${SPENDING.slice(4)}`), CodecError);
  assert.throws(() => announce(1n, new Uint8Array(33)), CodecError);
  assert.throws(() => announce(1n, hexToBytes(SPENDING).subarray(0, 32)), CodecError);
  assert.throws(() => announce(1n, offCurve), CodecError);
  assert.throws(() => announce(3n, hexToBytes(hybrid).subarray(0, -1)), CodecError);
  assert.throws(() => announce(3n, `${hybrid}00`), CodecError);
  assert.throws(() => announce(3n, `0x04${hybrid.slice(4)}`), CodecError);
  assert.throws(() => announce(3n, `${offCurve}${ciphertext}`), CodecError);
  assert.throws(() => encodeErc5564AnnounceCall(3n, SOURCE, hybrid, "0x"), /view tag/);
  assert.doesNotThrow(() => announce(42n, "0x01"));
  assert.throws(() => announce(42n, "0x"), CodecError);
});

test("meta-address parser identifies the two-key ERC-5564 and hybrid ERC-8441 formats", () => {
  for (const input of [`st:eth:${META}`, hexToBytes(META), META] as const) {
    assert.deepEqual(parseStealthMetaAddress(input), { schemeId: 1n, stealthMetaAddress: META });
  }
  assert.deepEqual(parseStealthMetaAddress(`st:eth:${HYBRID}`), { schemeId: 3n, stealthMetaAddress: HYBRID });
  assert.deepEqual(parseStealthMetaAddress(hexToBytes(HYBRID), 3), { schemeId: 3n, stealthMetaAddress: HYBRID });
  for (const raw of ["0x0102", `0x${"ab".repeat(1201)}`] as const) {
    assert.deepEqual(parseStealthMetaAddress(`st:eth:${raw}`, 42), { schemeId: 42n, stealthMetaAddress: raw });
  }
});

test("scheme 3 accepts ML-KEM-768 coefficients 0 and 3328 in both positions and an all-0xff rho", () => {
  // Alternate (3328, 0) and (0, 3328) across all 384 triplets.
  const hybrid: Hex = `${META}${"000d000000d0".repeat(192)}${"ff".repeat(32)}`;
  assert.deepEqual(parseStealthMetaAddress(hybrid), { schemeId: 3n, stealthMetaAddress: hybrid });
  const { data } = encodeErc6538RegisterKeysCall(3, hybrid);
  assert.equal(bytesToHex(hexToBytes(data).subarray(100, 100 + 1250)), hybrid);
});

for (const [coefficient, triplet] of [
  ["c0 = 3329", [0x01, 0x0d, 0x00]],
  ["c0 = 3330", [0x02, 0x0d, 0x00]],
  ["c1 = 3329", [0x00, 0x10, 0xd0]],
  ["c1 = 4095", [0x00, 0xf0, 0xff]],
] as const) {
  for (const offset of [0, 576, 1149]) {
    test(`scheme 3 rejects ML-KEM-768 ${coefficient} at encapsulation key byte ${offset}`, () => {
      const hybrid = hexToBytes(HYBRID);
      hybrid.set(triplet, 66 + offset);
      const error = { code: "CODEC", message: /ML-KEM-768.*3329/ };
      assert.throws(() => parseStealthMetaAddress(hybrid), error);
      assert.throws(() => parseStealthMetaAddress(`st:eth:${bytesToHex(hybrid)}`, 3), error);
      assert.throws(() => encodeErc6538RegisterKeysCall(3, hybrid), error);
    });
  }
}

test("meta-address parser rejects malformed inputs, invalid points and wrong known-scheme lengths", () => {
  for (const input of ["", "st:eth:", "st:eth:0x", "st:arb:0xabc0", "0xabc", "0xzz", new Uint8Array(0),
    SPENDING, `${META}ff`, `0x04${META.slice(4)}`, `0x02${"ff".repeat(32)}${VIEWING.slice(2)}`]) {
    assert.throws(() => parseStealthMetaAddress(input), CodecError);
  }
  assert.throws(() => parseStealthMetaAddress("0x", 2), /empty/);
  assert.throws(() => parseStealthMetaAddress(META, 3), /1250 bytes/);
  assert.throws(() => parseStealthMetaAddress(HYBRID, 1), /66 bytes/);
  assert.throws(() => parseStealthMetaAddress(META, -1), CodecError);
  assert.throws(() => parseStealthMetaAddress(META, 1n << 256n), CodecError);
});

const base = {
  stealthAddress: SOURCE, stealthCode: "0x", destination: VAULT, expectedDestination: VAULT,
  destinationCode: CLONE, destinationState: state(ANCHORED),
  implementation: IMPLEMENTATION, implementationCode: IMPLEMENTATION_CODE,
  expectedImplementationCodeHash: bytesToHex(keccak_256(hexToBytes(IMPLEMENTATION_CODE))),
} as const satisfies PlanStealthReceiveSweepParams;
const erc20 = { token: TOKEN, tokenCode: "0x6001", amount: 25n } as const;

test("stealth receive plans direct unsigned ETH and ERC-20 transactions, with ETH last", () => {
  const eth = { from: SOURCE, to: VAULT, value: 100n, data: "0x" };
  const token = { from: SOURCE, to: TOKEN, value: 0n, data: `0xa9059cbb${VAULT.slice(2).padStart(64, "0")}${word(25n)}` };
  assert.deepEqual(planStealthReceiveSweep({ ...base, nativeValueWei: 100n }).transactions, [eth]);
  assert.deepEqual(planStealthReceiveSweep({ ...base, erc20Transfers: [erc20] }).transactions, [token]);
  const both = planStealthReceiveSweep({ ...base, nativeValueWei: 100n, erc20Transfers: [erc20] });
  assert.deepEqual(both, { source: SOURCE, destination: VAULT, transactions: [token, eth] });
  assert.ok(Object.isFrozen(both) && Object.isFrozen(both.transactions) && both.transactions.every(Object.isFrozen));
});

test("stealth sweep accepts a draft EIP-7851 vault only with activation, PQ mode and a verified Glaux anchor", () => {
  const retired = {
    ...base, nativeValueWei: 100n, destinationCode: `0xef0101${ANCHOR.slice(2)}`,
    destinationDelegateCode: CLONE, eip7851Active: true, destinationState: state(ANCHORED | MODE_PQ),
  } as const;
  const plan = planStealthReceiveSweep(retired);
  assert.equal(plan.transactions[0]?.to, VAULT);
  assert.throws(() => planStealthReceiveSweep({ ...retired, eip7851Active: false }), /activation/);
  assert.throws(() => planStealthReceiveSweep({ ...retired, destinationState: state(ANCHORED) }), /PQ mode/);
  assert.throws(() => planStealthReceiveSweep({ ...retired, destinationDelegateCode: "0x" }), /anchor clone/);
  assert.throws(() => planStealthReceiveSweep({ ...retired, destinationCode: `0xef0101${VAULT.slice(2)}` }), /anchor clone/);
});

test("stealth sweep rejects delegated sources, invalid vault evidence, bad addresses and zero amounts", () => {
  const native = { ...base, nativeValueWei: 100n };
  for (const stealthCode of ["0xef01", `0xef0100${ANCHOR.slice(2)}`, "0xef0101", "0x6000"] as const) {
    assert.throws(() => planStealthReceiveSweep({ ...native, stealthCode }), /empty code/);
  }
  assert.throws(() => planStealthReceiveSweep({ ...native, stealthCode: `0xef0101${ANCHOR.slice(2)}` }), /retired ECDSA authority/);
  assert.throws(() => planStealthReceiveSweep({ ...native, stealthAddress: "0x12" }), CodecError);
  assert.throws(() => planStealthReceiveSweep({ ...native, stealthAddress: VAULT }), /must differ/);
  assert.throws(() => planStealthReceiveSweep({ ...native, destination: ZERO_ADDRESS }), /zero address/);
  assert.throws(() => planStealthReceiveSweep({ ...native, destination: ANCHOR }), /expected address/);
  for (const destinationCode of ["0x", `0xef0100${ANCHOR.slice(2)}`, glauxCloneRuntimeCode(ANCHOR)] as const) {
    assert.throws(() => planStealthReceiveSweep({ ...native, destinationCode }), /clone runtime/);
  }
  for (const destinationState of [ZERO_WORD, state(ANCHORED | UPGRADED), state(ANCHORED | LOCK)]) {
    assert.throws(() => planStealthReceiveSweep({ ...native, destinationState }), /Vault state/);
  }
  assert.throws(() => planStealthReceiveSweep({ ...native, implementationCode: "0x6001" }), /runtime pin/);
  assert.throws(() => planStealthReceiveSweep({ ...native, nativeValueWei: 0n }), /greater than zero/);
  assert.throws(() => planStealthReceiveSweep({ ...base, erc20Transfers: [{ ...erc20, amount: 0n }] }), /greater than zero/);
  assert.throws(() => planStealthReceiveSweep({ ...base, erc20Transfers: [{ ...erc20, token: "0x12" }] }), CodecError);
  assert.throws(() => planStealthReceiveSweep({ ...base, erc20Transfers: [{ ...erc20, tokenCode: "0x" }] }), /deployed token/);
  assert.throws(() => planStealthReceiveSweep({ ...base, erc20Transfers: [{ ...erc20, tokenCode: `0xef0101${ANCHOR.slice(2)}` }] }),
    /EIP-7851 delegation/);
  assert.throws(() => planStealthReceiveSweep({ ...base, erc20Transfers: [erc20, erc20] }), /listed twice/);
  assert.throws(() => planStealthReceiveSweep(base), /transfer is required/);
});
