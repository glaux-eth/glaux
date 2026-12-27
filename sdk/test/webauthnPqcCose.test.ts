// SPDX-License-Identifier: MIT

import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { createHash } from "node:crypto";
import { fileURLToPath } from "node:url";
import { test } from "node:test";

import * as sdk from "../src/index.js";

const {
  CborError, WebAuthnError,
  WEBAUTHN_FLAG_UP: FLAG_UP, WEBAUTHN_FLAG_UV: FLAG_UV, WEBAUTHN_FLAG_BE: FLAG_BE,
  WEBAUTHN_FLAG_BS: FLAG_BS, WEBAUTHN_FLAG_AT: FLAG_AT, WEBAUTHN_FLAG_ED: FLAG_ED,
  MAX_CBOR_DEPTH, MAX_CREDENTIAL_ID_LEN, P256_N, P256_HALF_N, P256_P, P256_GX, P256_GY,
  decodeCbor, decodeCborPrefix, encodeCbor, parseCosePublicKey, parseCosePublicKeyMap,
  encodeCoseAkpPublicKey, encodeCoseEs256PublicKey, encodeSpkiDerMlDsa, decodeSpkiDerMlDsa,
  encodeAuthenticatorData, parseAuthenticatorData, encodeAttestationObject, parseAttestationObject,
  p256IsOnCurve, p256ScalarMultG, es256DerToRaw, es256RawToDer,
  generateWebAuthnPqcVectors: generateVectors, concatBytes, uintToBytes,
} = sdk;

function hex(text: string): Uint8Array {
  return sdk.hexToBytes("0x" + text);
}

const rpIdHash = new Uint8Array(32).fill(0x42);
const aaguid = Uint8Array.from({ length: 16 }, (_, i) => i);
const credentialId = Uint8Array.from({ length: 32 }, (_, i) => i + 32);
const attestedFlags = FLAG_UP | FLAG_UV | FLAG_AT;
const one = uintToBytes(1n, 32);
const gx = uintToBytes(P256_GX, 32);
const gy = uintToBytes(P256_GY, 32);
const es256Cose = encodeCoseEs256PublicKey(gx, gy);
const attested = { aaguid, credentialId, coseKeyBytes: es256Cose };

test("the package root exposes only WebAuthn-specific names for flags and vectors", () => {
  assert.deepEqual([FLAG_UP, FLAG_UV, FLAG_BE, FLAG_BS, FLAG_AT, FLAG_ED], [0x01, 0x04, 0x08, 0x10, 0x40, 0x80]);
  for (const name of ["generateVectors", "FLAG_UP", "FLAG_UV", "FLAG_BE", "FLAG_BS", "FLAG_AT", "FLAG_ED"]) {
    assert.equal(name in sdk, false, name);
  }
});

test("CBOR encoding uses RFC 8949 bytewise key order and preserves UTF-8 BOMs", () => {
  const value = new Map<sdk.CborMapKey, sdk.CborValue>([
    ["\ufefffmt", [true, false, null]],
    [Uint8Array.of(0xff), "🔑"],
    [-1, 0],
    [24, 1],
  ]);
  const encoded = hex("a4181801200041ff64f09f949166efbbbf666d7483f5f4f6");
  assert.deepEqual(encodeCbor(value), encoded);
  assert.deepEqual(decodeCbor(encoded), value);
  const wrapped = concatBytes(hex("0000"), encoded, hex("00"));
  assert.deepEqual(decodeCborPrefix(wrapped.subarray(1), 1), [value, encoded.length + 1]);
  assert.equal(decodeCbor(hex("66efbbbf666d74")), "\ufefffmt");

  for (const n of [23, 24, 255, 256, 65535, 65536, 0xffffffff, 0x100000000]) {
    assert.equal(decodeCbor(encodeCbor(n)), n);
    assert.equal(decodeCbor(encodeCbor(-1 - n)), -1 - n);
  }
  assert.equal(decodeCbor(encodeCbor((1n << 64n) - 1n)), (1n << 64n) - 1n);
  assert.equal(decodeCbor(encodeCbor(-(1n << 64n))), -(1n << 64n));
  assert.equal(decodeCbor(encodeCbor(Number.MAX_SAFE_INTEGER)), Number.MAX_SAFE_INTEGER);
  assert.equal(decodeCbor(encodeCbor(BigInt(Number.MIN_SAFE_INTEGER) - 1n)), BigInt(Number.MIN_SAFE_INTEGER) - 1n);
});

test("strict CBOR rejects malformed or unsupported items", () => {
  const malformed = [
    "", "1805", "190020", "3806", "1a0000ffff", "1b00000000ffffffff", "3a0000ffff", "3b00000000ffffffff",
    "5817", "7817", "9800", "b800", "1800", "18", "1901", "1a000001", "1b00000000000000",
    "bf0107ff", "5f41aaff", "7fff", "9fff", "1c", "1d", "1e", "ff",
    "a201070102", "a263666d74646e6f6e6563666d74646e6f6e65", "a2410100410101", "a1f501", "a18001",
    "a1010700", "0100", "62c328", "63eda080", "c000", "f7", "f814", "f93c00", "4201", "8201", "a101",
  ];
  for (const raw of malformed) assert.throws(() => decodeCbor(hex(raw)), CborError, raw);
  for (const major of [0x5b, 0x7b, 0x9b, 0xbb]) {
    assert.throws(() => decodeCbor(concatBytes(Uint8Array.of(major), new Uint8Array(8).fill(0xff))), CborError);
  }
  for (const offset of [-1, 1, 0.5, true as unknown as number]) {
    assert.throws(() => decodeCborPrefix(hex("01"), offset), CborError);
  }
  assert.throws(() => decodeCbor([1] as unknown as Uint8Array), CborError);
  for (const value of [
    1n << 64n, -(1n << 64n) - 1n, Number.MAX_SAFE_INTEGER + 1, 1.5, "\ud800", "\udc00",
    new Date(), new Set([1]), new ArrayBuffer(4), new Map([[true, 1]]),
    new Map<unknown, number>([[1, 0], [1n, 1]]), new Map([[one, 0], [one.slice(), 1]]),
  ]) {
    assert.throws(() => encodeCbor(value), CborError);
  }
  let nested: sdk.CborValue = 0;
  for (let i = 0; i < MAX_CBOR_DEPTH; i++) nested = [nested];
  assert.deepEqual(decodeCbor(encodeCbor(nested)), nested);
  assert.throws(() => encodeCbor([nested]), CborError);
  assert.throws(() => decodeCbor(concatBytes(hex("81"), encodeCbor(nested))), CborError);
});

test("AKP, attested credentials, and exact RFC 9881 SPKI for all three ML-DSA variants", () => {
  const variants = [
    [-48, "ML-DSA-44", 1312, 2420, "30820532300b06096086480165030403110382052100"],
    [-49, "ML-DSA-65", 1952, 3309, "308207b2300b0609608648016503040312038207a100"],
    [-50, "ML-DSA-87", 2592, 4627, "30820a32300b060960864801650304031303820a2100"],
  ] as const;
  for (const [alg, name, length, sigLen, prefix] of variants) {
    const pub = Uint8Array.from({ length }, (_, i) => (i * 73 + 19) & 0xff);
    const cose = encodeCoseAkpPublicKey(alg, pub);
    const auth = encodeAuthenticatorData(rpIdHash, attestedFlags, 7, { ...attested, coseKeyBytes: cose });
    const parsed = parseAttestationObject(encodeAttestationObject(auth));
    assert.deepEqual(parsed, {
      fmt: "none", attStmt: new Map(), authDataBytes: auth,
      authData: {
        rpIdHash, flags: attestedFlags, signCount: 7, aaguid, credentialId, coseKeyBytes: cose,
        publicKey: { kty: 7, alg, algorithm: name, pubBytes: pub, crv: null, x: null, y: null },
        extensions: null,
      },
    });
    const spki = encodeSpkiDerMlDsa(alg, pub);
    assert.deepEqual(spki, concatBytes(hex(prefix), pub));
    assert.deepEqual(decodeSpkiDerMlDsa(alg, spki), pub);
    assert.equal(sdk.ML_DSA_SPECS.get(alg)?.sigLen, sigLen);

    for (const badLength of [length - 1, length + 1]) {
      const bad = new Uint8Array(badLength);
      assert.throws(() => encodeCoseAkpPublicKey(alg, bad), WebAuthnError);
      assert.throws(() => parseCosePublicKey(encodeCbor(new Map<number, unknown>([[1, 7], [3, alg], [-1, bad]]))),
        WebAuthnError);
      assert.throws(() => encodeSpkiDerMlDsa(alg, bad), WebAuthnError);
    }
    const badPrefix = spki.slice();
    badPrefix[14] = badPrefix[14]! ^ 1;
    const unusedBits = spki.slice();
    unusedBits[hex(prefix).length - 1] = 1;
    for (const malformed of [badPrefix, unusedBits, spki.subarray(1), concatBytes(spki, hex("00"))]) {
      assert.throws(() => decodeSpkiDerMlDsa(alg, malformed), WebAuthnError);
    }
    assert.throws(() => decodeSpkiDerMlDsa(alg === -48 ? -49 : -48, spki), WebAuthnError);
  }
  const akp = new Map<unknown, unknown>([[1, 7], [3, -49], [-1, new Uint8Array(1952)]]);
  assert.throws(() => parseCosePublicKey(encodeCbor(new Map([...akp, [-2, one]]))), /private seed/);
  for (const [label, value] of [[5, 0], ["1", 7], [true, 7], [1, true], [3, -7], [-1, "key"]]) {
    assert.throws(() => parseCosePublicKeyMap(new Map([...akp, [label, value]])), WebAuthnError);
  }
  assert.throws(() => encodeCoseAkpPublicKey(-7, new Uint8Array(1952)), WebAuthnError);
  assert.throws(() => encodeSpkiDerMlDsa(-7, new Uint8Array(1952)), WebAuthnError);
  assert.throws(() => decodeSpkiDerMlDsa(-7, one), WebAuthnError);
});

test("ES256 COSE requires a canonical affine P-256 point and exact EC2 labels", () => {
  assert.deepEqual(p256ScalarMultG(1n), [P256_GX, P256_GY]);
  for (const invalid of [0n, P256_N]) assert.throws(() => p256ScalarMultG(invalid), WebAuthnError);
  assert.ok(p256IsOnCurve(P256_GX, P256_GY));
  for (const [x, y] of [[-1n, P256_GY], [P256_P, P256_GY], [P256_GX, P256_P], [1n, 1n]] as const) {
    assert.equal(p256IsOnCurve(x, y), false);
  }
  const [scalarX, scalarY] = p256ScalarMultG(0x123456789abcdefn);
  const x = uintToBytes(scalarX, 32);
  const y = uintToBytes(scalarY, 32);
  const authData = encodeAuthenticatorData(rpIdHash, attestedFlags, 42,
    { ...attested, coseKeyBytes: encodeCoseEs256PublicKey(x, y) });
  assert.deepEqual(parseAttestationObject(encodeAttestationObject(authData)).authData.publicKey,
    { kty: 2, alg: -7, algorithm: "ES256", crv: 1, x, y, pubBytes: concatBytes(x, y) });

  assert.throws(() => encodeCoseEs256PublicKey(one, one), /not on NIST P-256/);
  assert.throws(() => encodeCoseEs256PublicKey(gx.subarray(1), gy), WebAuthnError);
  assert.throws(() => encodeCoseEs256PublicKey(gx, gy.subarray(1)), WebAuthnError);
  const ec2 = new Map<number, unknown>([[1, 2], [3, -7], [-1, 1], [-2, gx], [-3, gy]]);
  for (const [label, value] of [[-1, true], [-1, 2], [3, -49], [-2, one], [-3, one], [-2, "x"],
    [-3, gy.subarray(1)], [4, []]] as const) {
    assert.throws(() => parseCosePublicKey(encodeCbor(new Map(ec2).set(label, value))), WebAuthnError);
  }
  assert.throws(() => parseCosePublicKey(encodeCbor(new Map(ec2).set(-2, one).set(-3, one))), WebAuthnError);
  assert.throws(() => parseCosePublicKey(hex("80")), WebAuthnError);
});

test("authenticatorData validates AT, ED, BS/BE, lengths and full consumption", () => {
  const opts = { requireAttestedCredential: false };
  const withoutAt = encodeAuthenticatorData(rpIdHash, FLAG_UP, 9);
  assert.throws(() => parseAuthenticatorData(withoutAt), /missing AT flag/);
  assert.throws(() => parseAttestationObject(encodeAttestationObject(withoutAt)), /missing AT flag/);
  assert.equal(parseAuthenticatorData(withoutAt, opts).publicKey, null);
  for (const badOpt of [undefined, null, 0, "", NaN]) {
    const unset = { requireAttestedCredential: badOpt } as never;
    assert.throws(() => parseAuthenticatorData(withoutAt, unset), /missing AT flag/);
    assert.throws(() => parseAttestationObject(encodeAttestationObject(withoutAt), unset), /missing AT flag/);
  }
  const noAtWithExtensions = encodeAuthenticatorData(rpIdHash, FLAG_UP | FLAG_ED, 9,
    { extensions: { credProps: { rk: true } } });
  assert.deepEqual(parseAuthenticatorData(noAtWithExtensions, opts).extensions,
    new Map([["credProps", new Map([["rk", true]])]]));
  const extensions = new Map([["credProps", new Map([["rk", true]])]]);
  const withEd = encodeAuthenticatorData(rpIdHash, attestedFlags | FLAG_ED, 3, { ...attested, extensions });
  assert.deepEqual(parseAuthenticatorData(withEd).extensions, extensions);
  assert.deepEqual(parseAuthenticatorData(withEd).publicKey?.pubBytes, concatBytes(gx, gy));

  assert.throws(() => encodeAuthenticatorData(rpIdHash, FLAG_UP | FLAG_BS, 0), /BS .* without BE/);
  const badFlags = concatBytes(rpIdHash, Uint8Array.of(FLAG_UP | FLAG_BS), new Uint8Array(4));
  assert.throws(() => parseAuthenticatorData(badFlags, opts), /BS .* without BE/);
  const backedUp = FLAG_UP | FLAG_BE | FLAG_BS;
  assert.equal(parseAuthenticatorData(encodeAuthenticatorData(rpIdHash, backedUp, 0), opts).flags, backedUp);

  assert.throws(() => encodeAuthenticatorData(rpIdHash, true as unknown as number, 0), WebAuthnError);
  assert.throws(() => encodeAuthenticatorData(rpIdHash.subarray(1), 0, 0), WebAuthnError);
  assert.throws(() => encodeAuthenticatorData(rpIdHash, 256, 0), WebAuthnError);
  assert.throws(() => encodeAuthenticatorData(rpIdHash, 0, 0x100000000), WebAuthnError);
  assert.throws(() => encodeAuthenticatorData(rpIdHash, 0, 0, attested), WebAuthnError);
  assert.throws(() => encodeAuthenticatorData(rpIdHash, 0, 0, { extensions }), WebAuthnError);
  assert.throws(() => encodeAuthenticatorData(rpIdHash, FLAG_ED, 0, { extensions: [1, 2] } as never), WebAuthnError);
  assert.throws(() => encodeAuthenticatorData(rpIdHash, FLAG_ED, 0), WebAuthnError);
  assert.throws(() => encodeAuthenticatorData(rpIdHash, FLAG_AT, 0, { ...attested, aaguid: one }), WebAuthnError);
  assert.throws(() => encodeAuthenticatorData(rpIdHash, FLAG_AT, 0, { ...attested, coseKeyBytes: null }), WebAuthnError);
  assert.throws(() => encodeAuthenticatorData(rpIdHash, FLAG_AT, 0, { ...attested, coseKeyBytes: hex("a0") }),
    WebAuthnError);
  for (const length of [0, MAX_CREDENTIAL_ID_LEN + 1]) {
    assert.throws(() => encodeAuthenticatorData(rpIdHash, FLAG_AT, 0, { ...attested, credentialId: new Uint8Array(length) }),
      WebAuthnError);
  }
  const max = encodeAuthenticatorData(rpIdHash, FLAG_AT, 0xffffffff,
    { ...attested, credentialId: new Uint8Array(MAX_CREDENTIAL_ID_LEN) });
  assert.equal(parseAuthenticatorData(max).credentialId?.length, MAX_CREDENTIAL_ID_LEN);
  assert.equal(parseAuthenticatorData(max).signCount, 0xffffffff);
  const withAt = encodeAuthenticatorData(rpIdHash, attestedFlags, 0, attested);
  for (const length of [36, 54, 55, 55 + credentialId.length - 1]) {
    assert.throws(() => parseAuthenticatorData(withAt.subarray(0, length)), WebAuthnError);
  }
  for (const len of ["0000", "0400"]) {
    assert.throws(() => parseAuthenticatorData(concatBytes(withAt.subarray(0, 53), hex(len), withAt.subarray(55))),
      /credentialIdLength/);
  }
  for (const valid of [withAt, withEd]) {
    assert.throws(() => parseAuthenticatorData(concatBytes(valid, hex("00"))), /trailing bytes/);
  }
  const badExtension = concatBytes(withEd.subarray(0, withAt.length), hex("80"));
  assert.throws(() => parseAuthenticatorData(badExtension), /extensions must be a CBOR map/);
  assert.throws(() => parseAuthenticatorData(withEd.subarray(0, withAt.length)), CborError);
});

test("attestationObject enforces its three fields and preserves BOM-prefixed formats", () => {
  const opts = { requireAttestedCredential: false };
  const authData = encodeAuthenticatorData(rpIdHash, FLAG_UP, 1);
  assert.throws(() => encodeAttestationObject(authData, { fmt: "none", attStmt: { sig: one } }), WebAuthnError);
  for (const bad of [
    { fmt: "none", attStmt: {}, authData, extra: 1 },
    { fmt: "none", attStmt: { sig: one }, authData },
    { fmt: "none", attStmt: [], authData },
    { fmt: "", attStmt: {}, authData },
    { fmt: "none", attStmt: {}, authData: [] },
    { "\ufefffmt": "none", "\ufeffattStmt": {}, "\ufeffauthData": authData },
    [authData],
  ]) assert.throws(() => parseAttestationObject(encodeCbor(bad), opts), WebAuthnError);
  for (const [fmt, attStmt] of [["\ufeffnone", { sig: one }], ["\ufeffpacked", {}]] as const) {
    assert.equal(parseAttestationObject(encodeCbor({ fmt, attStmt, authData }), opts).fmt, fmt);
  }
  const inherited = Object.create({ rejectHighS: true, requireAttestedCredential: false });
  assert.throws(() => parseAuthenticatorData(authData, inherited), WebAuthnError);
  assert.throws(() => parseAttestationObject(encodeAttestationObject(authData), inherited), WebAuthnError);
});

test("strict EIP-7951 DER normalization and scalar boundaries", () => {
  const r = 0x9a8b7c6d5e4f302112233445566778899aabbccddeeff0011223344556677889n;
  const sLow = 0x112233445566778899aabbccddeeff00112233445566778899aabbccddeeff01n;
  const rawLow = concatBytes(uintToBytes(r, 32), uintToBytes(sLow, 32));
  const rawHigh = concatBytes(uintToBytes(r, 32), uintToBytes(P256_N - sLow, 32));
  const derLow = es256RawToDer(rawLow);
  const derHigh = es256RawToDer(rawHigh);
  assert.ok([70, 71, 72].includes(derLow.length));
  assert.deepEqual(es256DerToRaw(derLow), rawLow);
  assert.deepEqual(es256DerToRaw(derLow, { rejectHighS: true }), rawLow);
  assert.deepEqual(es256DerToRaw(derHigh), rawLow);
  assert.deepEqual(es256DerToRaw(derHigh, Object.create({ rejectHighS: true })), rawLow);
  assert.throws(() => es256DerToRaw(derHigh, { rejectHighS: true }), /strict low-s consumer policy/);

  const halfN = concatBytes(one, uintToBytes(P256_HALF_N, 32));
  const halfNPlusOne = es256RawToDer(concatBytes(one, uintToBytes(P256_HALF_N + 1n, 32)));
  assert.deepEqual(es256DerToRaw(es256RawToDer(halfN), { rejectHighS: true }), halfN);
  assert.deepEqual(es256DerToRaw(halfNPlusOne, { rejectHighS: false }), halfN);
  assert.throws(() => es256DerToRaw(halfNPlusOne, { rejectHighS: true }), /strict low-s consumer policy/);
  const minDer = es256RawToDer(concatBytes(one, one));
  assert.deepEqual(minDer, hex("3006020101020101"));
  assert.deepEqual(es256DerToRaw(minDer), concatBytes(one, one));
  assert.throws(() => es256DerToRaw(minDer.subarray(0, 7)), WebAuthnError);
  assert.equal(es256RawToDer(concatBytes(uintToBytes(P256_N - 1n, 32), uintToBytes(P256_N - 1n, 32))).length, 72);

  const derN = concatBytes(hex("022100"), uintToBytes(P256_N, 32));
  for (const bad of [
    hex("3006020100020101"), hex("3006020101020100"),
    concatBytes(hex("3026"), derN, hex("020101")), concatBytes(hex("3026020101"), derN),
    hex("3006020180020101"), hex("308106020101020101"),
    hex("300602020001020101"), hex("300702020001020101"), hex("300702010102010100"),
    hex("3006020101020201"), hex("3006020101030101"), hex("3106020101020101"),
    hex("300702010102810101"), hex("3006020101020000"), hex("3006020401020304"),
    concatBytes(es256RawToDer(halfN), hex("00")),
  ]) {
    assert.throws(() => es256DerToRaw(bad, { rejectHighS: false }), WebAuthnError);
  }
  for (const bad of [one, new Uint8Array(64), concatBytes(one, uintToBytes(P256_N, 32))]) {
    assert.throws(() => es256RawToDer(bad), WebAuthnError);
  }
});

test("canonical vectors match the Python CLI byte for byte and the pinned reference digest", () => {
  const vectors = generateVectors();
  assert.deepEqual(vectors.pubKeyCredParams_probe_order, [-49, -48, -50, -7]);
  assert.deepEqual(vectors.vectors.map((vector) => vector.name), ["ML-DSA-44", "ML-DSA-65", "ML-DSA-87", "ES256"]);
  const es256 = vectors.vectors.find((vector) => vector.name === "ES256");
  assert.ok(es256);
  const expectedRaw = hex(es256.eip7951.normalized_raw_64b_hex);
  assert.deepEqual(es256DerToRaw(hex(es256.eip7951.der_low_s_hex), { rejectHighS: true }), expectedRaw);
  assert.deepEqual(es256DerToRaw(hex(es256.eip7951.der_high_s_hex)), expectedRaw);
  assert.throws(() => es256DerToRaw(hex(es256.eip7951.der_high_s_hex), { rejectHighS: true }), WebAuthnError);
  assert.deepEqual(parseCosePublicKey(hex(es256.cose_key_hex)).pubBytes, hex(es256.x_hex + es256.y_hex));
  assert.deepEqual(parseAttestationObject(hex(es256.attestation_object_hex)).authDataBytes, hex(es256.auth_data_hex));

  const json = JSON.stringify(vectors, null, 2) + "\n";
  const script = fileURLToPath(new URL("../../scripts/tools/webauthn_pqc_cose.py", import.meta.url));
  assert.equal(execFileSync(process.env.GLAUX_PYTHON || "python3", [script, "--vectors"], { encoding: "utf8" }), json);
  assert.equal(createHash("sha256").update(json).digest("hex"),
    "31e26ec4f03a4f5d7c8c0cbdd47079bd4fe257b0753c666e775e3bf1bf7a8c3f");
});
