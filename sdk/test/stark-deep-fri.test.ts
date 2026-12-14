// SPDX-License-Identifier: MIT
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { test } from "node:test";

import {
  type DeepFriElement, type DeepFriStatement, type Hex, CodecError, DEEP_FRI_CONSTANTS_DIGEST,
  DEEP_FRI_HEADER_BYTES, DEEP_FRI_MONOMIAL_TABLE, DEEP_FRI_PROGRAM_ID, bytesToHex, concatBytes,
  decodeDeepFriProof, deriveDeepFriTranscript, hexToBytes, uintToBytes, verifyDeepFri,
} from "../src/index.js";

interface Vector extends DeepFriStatement {
  proof: Hex;
  proofBytes: number;
  roots: Hex[];
  ood: Hex;
  finalConst: Hex;
  powNonce: Hex;
  powHash: Hex;
  state: Hex;
  queries: number[];
  alpha: Hex;
  z: Hex;
  rho: Hex;
  eta: Hex;
  beta: Hex;
}

const vectors = JSON.parse(readFileSync(new URL("../../test/vectors/stark/stark-deep-fri.json", import.meta.url), "utf8")) as {
  monomialTable: Hex;
  constantsDigest: Hex;
  programId: Hex;
  valid: Vector[];
  negative: { name: string; base: number; offset: number; remove: number; insert: Hex }[];
  authenticatedNegative: { name: string; base: number; proof: Hex }[];
};

const encode = (values: DeepFriElement[]) =>
  bytesToHex(concatBytes(...values.flatMap(([a, b]) => [uintToBytes(a, 8), uintToBytes(b, 8)])));

test("DEEP-FRI table, digest and program ID match the pinned vectors", () => {
  assert.equal(DEEP_FRI_HEADER_BYTES, 584);
  assert.equal(hexToBytes(DEEP_FRI_MONOMIAL_TABLE).length, 688);
  assert.equal(DEEP_FRI_MONOMIAL_TABLE, vectors.monomialTable);
  assert.equal(DEEP_FRI_CONSTANTS_DIGEST, vectors.constantsDigest);
  assert.equal(DEEP_FRI_PROGRAM_ID, vectors.programId);
});

for (const v of vectors.valid) {
  test(`DEEP-FRI ${v.numQueries}/${v.grindingBits} ${v.publicInputsHash.slice(0, 10)}`, () => {
    const data = hexToBytes(v.proof);
    assert.equal(data.length, v.proofBytes);
    const t = deriveDeepFriTranscript(v, data.slice(0, DEEP_FRI_HEADER_BYTES));
    assert.deepEqual(t.roots.map(bytesToHex), v.roots);
    assert.equal(encode(t.ood), v.ood);
    assert.equal(encode([t.finalConst]), v.finalConst);
    assert.equal(bytesToHex(t.powNonce), v.powNonce);
    assert.equal(bytesToHex(t.powHash), v.powHash);
    assert.equal(bytesToHex(t.state), v.state);
    assert.deepEqual(t.queries, v.queries);
    assert.equal(encode(t.alpha), v.alpha);
    assert.equal(encode([t.z]), v.z);
    assert.equal(encode(t.rho), v.rho);
    assert.equal(encode([t.eta]), v.eta);
    assert.equal(encode(t.beta), v.beta);
    assert.ok(t.z[1] > 0n && t.eta[1] > 0n);
    const { layers } = decodeDeepFriProof(v, v.proof);
    assert.equal(layers.length, 6);
    layers.forEach((layer, id) => {
      const pairs = [128, 128, 64, 32, 16, 8][id]!;
      const indices = [...new Set(v.queries.map(q => q % pairs))].sort((a, b) => a - b);
      assert.deepEqual([...layer.keys()], indices);
    });
    assert.ok(verifyDeepFri(v, data));
  });
}

test("reject malformed DEEP-FRI openings, nonce and header fields", () => {
  for (const { name, base, offset, remove, insert } of vectors.negative) {
    const v = vectors.valid[base]!;
    const proof = hexToBytes(v.proof);
    const bad = concatBytes(proof.slice(0, offset), hexToBytes(insert), proof.slice(offset + remove));
    assert.equal(verifyDeepFri(v, bad), false, name);
    if (name === "nonce") assert.throws(() => deriveDeepFriTranscript(v, bad), /nonce/);
  }
  const v = vectors.valid[0]!;
  const bad = hexToBytes(v.proof);
  bad.set(uintToBytes(0xffffffff00000001n, 8), 584);
  assert.throws(() => decodeDeepFriProof(v, bad), /Noncanonical/);
  assert.throws(() => decodeDeepFriProof(v, bad.slice(0, 583)), CodecError);
  const proof = hexToBytes(v.proof);
  const reordered = concatBytes(proof.slice(0, 584), proof.slice(712, 840), proof.slice(584, 712), proof.slice(840));
  assert.equal(verifyDeepFri(v, reordered), false);
});

test("valid Merkle openings still require the OOD identity and all five folds", () => {
  assert.equal(vectors.authenticatedNegative.length, 6);
  for (const { name, base, proof } of vectors.authenticatedNegative) {
    const statement = vectors.valid[base]!;
    assert.equal(decodeDeepFriProof(statement, proof).layers.length, 6);
    assert.equal(verifyDeepFri(statement, proof), false, name);
  }
});

test("each part of the DEEP-FRI statement is binding", () => {
  const v = vectors.valid[0]!;
  const other = vectors.valid[3]!;
  assert.equal(v.targetCommitment, other.targetCommitment);
  assert.notEqual(v.publicInputsHash, other.publicInputsHash);
  for (const change of [
    { publicInputsHash: other.publicInputsHash }, { verifierAddress: new Uint8Array(20) },
    { targetCommitment: new Uint8Array(32) }, { targetCommitment: new Uint8Array(32).fill(255) },
    { numQueries: 8 }, { numQueries: 129 }, { numQueries: 8.5 }, { grindingBits: 1 }, { grindingBits: 25 },
  ]) assert.equal(verifyDeepFri({ ...v, ...change }, v.proof), false);
});
