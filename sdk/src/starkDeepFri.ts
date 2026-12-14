// SPDX-License-Identifier: MIT

/**
 * Experimental non-zero-knowledge Poseidon2 preimage STARK. Published openings can
 * reveal the witness. This does not prove SLH-DSA signatures. Never use it alone
 * for authorization. Obtain all statement fields independently of the proof.
 */
import { keccak_256 } from "@noble/hashes/sha3";
import {
  type BytesLike, bytesEqual, bytesToHex, bytesToUint, concatBytes, hexToBytes, toBytes, utf8ToBytes,
} from "./bytes.js";
import { CodecError } from "./errors.js";

export interface DeepFriStatement {
  readonly verifierAddress: BytesLike;
  readonly publicInputsHash: BytesLike;
  readonly targetCommitment: BytesLike;
  readonly numQueries: number;
  readonly grindingBits: number;
}

export type DeepFriElement = readonly [real: bigint, imaginary: bigint];
type K = DeepFriElement;
const P = 0xffffffff00000001n;
const G = 13797081185216407910n;
const INV_TWO = 9223372034707292161n;
const INV_OFFSET = 2635249152773512046n;
const ZERO: K = [0n, 0n];
const ONE: K = [1n, 0n];

function check(ok: boolean, reason: string): asserts ok {
  if (!ok) throw new CodecError(reason);
}

const mod = (a: bigint) => ((a % P) + P) % P;
const base = (a: bigint): K => [mod(a), 0n];
const add = ([a, b]: K, [c, d]: K): K => [mod(a + c), mod(b + d)];
const sub = ([a, b]: K, [c, d]: K): K => [mod(a - c), mod(b - d)];
const mul = ([a, b]: K, [c, d]: K): K => [mod(a * c + 7n * b * d), mod(a * d + b * c)];
const scale = ([a, b]: K, c: bigint): K => [mod(a * c), mod(b * c)];
const equal = (a: K, b: K) => a[0] === b[0] && a[1] === b[1];
const product = (...terms: K[]) => terms.reduce(mul, ONE);
const range = (n: number) => Array.from({ length: n }, (_, i) => i);

function seventh(x: K): K {
  const x2 = mul(x, x);
  return product(x, x2, mul(x2, x2));
}

function limbs(data: Uint8Array): bigint[] {
  check(data.length % 8 === 0, "Incomplete field element");
  return range(data.length / 8).map(i => {
    const v = bytesToUint(data.subarray(i * 8, i * 8 + 8));
    check(v < P, "Noncanonical field element");
    return v;
  });
}

function elements(data: Uint8Array): K[] {
  check(data.length % 16 === 0, "Incomplete extension element");
  const values = limbs(data);
  return range(values.length / 2).map(i => [values[2 * i]!, values[2 * i + 1]!]);
}

// Lane-major, low degree first. See the table generator in poseidon2_goldilocks.py.
export const DEEP_FRI_MONOMIAL_TABLE = (
  "0x6359e48f4269bec08405c91272d3d3226ec41e650eea43eb58b995b4f3e9931c20ec0d3cfaf45ca41ac1d96fd59326f0" +
  "f7771c06f9e11c1f4adfd1638eeea8d6364154e9f594a96dfc44d9e2edb3169d7468f980f051c9b7fa7b1751b7b83d23" +
  "8ed66e8da9ac5912ba483d2a69e2e2b0a7966fe1a30c4dbe12559bbf17a9b51adae17c5cc5baf1303ab30afce9605f8f" +
  "d5d78f67392c20966d6281d2e31f3193635607bb06143d6cb3440580cee3f63b05a572e3738aa8f8e583e87e72dd5697" +
  "f06174b5534ee7918066f32d5f7a37bbba076cbdb4d2885e0a7402bba92b77d237895fce1caf94d8deaf2ba8ca98c773" +
  "b35d77c1ab428c4d222828c168498fbd37d71277b6512b22023aef58c5a39f52c855ca86fadc9c1d95116c558d257ae6" +
  "6e9f62a1d3e185c3a2fed6144d20ed2cca40a86253eb8f805f0adc2fd61dffd2f1746e1c97ae88a64d7710bdac10383e" +
  "bbc2ae6bcb1e6cc004a7d275606b9955776f20da9b0c373581f402dc23a425b16103e08e06d56131e9502c8c442fef57" +
  "6564bde75309c246aaed06f7c7bcd8051a4256fe90acaa7b8ba6e61fe2963386c93a7309e546ac7db7a069c1b145ae80" +
  "48b49528e8c3b69bc23aeb21a0032c390c572d0abea5b6c4a4046166649403e4b291df030c75aad7b9e23826a78e9dc3" +
  "2b7f0397eb9cd09c87a91a9cb1c97cd4f67ac9442f8e8659b78d958fa31bf19106a0c20d59350e3b9298532a4519af5c" +
  "a11cead42edbc320bd035ae776b53faf1ce236abf3976876287a8f0cae5bca3f3ee8852abd963ff265fdaf8290a7c6c4" +
  "870ac7b052760af1c40509e1a1b0598097692ed16c6269eb199fcae8c64a3c82ad26f163f25ab0907ee3057c6a382758" +
  "f8f49aaa1f23c92492b9a550f7c7db06354261e0967860457742a5d3cfe7209acf34edad193df2ae141be5ccec126963" +
  "7ceedb9c6476f4e700b1d613b18b30ca"
);
const tableBytes = hexToBytes(DEEP_FRI_MONOMIAL_TABLE);
const table = limbs(tableBytes);
const digest = keccak_256(tableBytes);
const program = keccak_256(concatBytes(utf8ToBytes("glaux.poseidon2.deepfri.v1"), digest));
export const DEEP_FRI_CONSTANTS_DIGEST = bytesToHex(digest);
export const DEEP_FRI_PROGRAM_ID = bytesToHex(program);
export const DEEP_FRI_HEADER_BYTES = 584;

const byte = (value: number) => Uint8Array.of(value);
const absorb = (s: Uint8Array, tag: number, message: Uint8Array) =>
  keccak_256(concatBytes(byte(tag), s, message));

function challenge(s: Uint8Array, tag: number, i = 0): K {
  const limb = (j: number) => bytesToUint(absorb(s, tag, Uint8Array.of(i, j)));
  const im = limb(1);
  return [limb(0) % P, tag === 17 || tag === 19 ? 1n + im % (P - 1n) : im % P];
}

/** Parse the 584-byte header and replay the transcript, including the nonce check. */
export function deriveDeepFriTranscript(statement: DeepFriStatement, proof: BytesLike) {
  const data = toBytes(proof, "proof");
  check(data.length >= DEEP_FRI_HEADER_BYTES, "Short DEEP-FRI header");
  const { numQueries, grindingBits } = statement;
  check(Number.isInteger(numQueries) && numQueries >= 8 && numQueries <= 128, "Invalid query count");
  check(Number.isInteger(grindingBits) && grindingBits >= 0 && grindingBits <= 24, "Invalid grinding bits");
  const target = toBytes(statement.targetCommitment, "targetCommitment", 32);
  const commitment = limbs(target);
  let s = keccak_256(concatBytes(program, toBytes(statement.verifierAddress, "verifierAddress", 20),
    toBytes(statement.publicInputsHash, "publicInputsHash", 32), target, byte(numQueries), byte(grindingBits)));
  const roots = [0, 32, 432, 464, 496, 528].map(i => data.slice(i, i + 32));
  s = absorb(s, 2, roots[0]!);
  const alpha = range(32).map(i => challenge(s, 16, i));
  s = absorb(s, 3, roots[1]!);
  const z = challenge(s, 17);
  const oodBytes = data.subarray(64, 432);
  const ood = elements(oodBytes);
  s = absorb(s, 4, oodBytes);
  const rho = range(23).map(i => challenge(s, 18, i));
  const eta = challenge(s, 19);
  const beta = [challenge(s, 20)];
  for (let r = 1; r <= 4; r++) {
    s = absorb(s, 5, concatBytes(byte(r), roots[r + 1]!));
    beta.push(challenge(s, 20, r));
  }
  const finalBytes = data.subarray(560, 576);
  const finalConst = elements(finalBytes)[0]!;
  s = absorb(s, 6, finalBytes);
  const powNonce = data.slice(576, 584);
  const powHash = absorb(s, 7, powNonce);
  check((bytesToUint(powHash) >> BigInt(256 - grindingBits)) === 0n, "Invalid grinding nonce");
  s = absorb(s, 8, powNonce);
  const queries = range(numQueries).map(i => absorb(s, 9, byte(i))[31]! & 127);
  return { commitment, roots, alpha, z, ood, rho, eta, beta, finalConst, powNonce, powHash, state: s, queries };
}

type Transcript = ReturnType<typeof deriveDeepFriTranscript>;
type Layer = Map<number, K[]>;

/** Authenticate all six multiproofs and decode their unique leaves. AIR and folds are checked by verifyDeepFri. */
export function decodeDeepFriProof(statement: DeepFriStatement, proof: BytesLike) {
  const data = toBytes(proof, "proof");
  const transcript = deriveDeepFriTranscript(statement, data);
  let cursor = DEEP_FRI_HEADER_BYTES;
  function read(length: number) {
    const start = cursor;
    cursor += length;
    check(cursor <= data.length, "Truncated multiproof");
    return data.subarray(start, cursor);
  }
  const layers = transcript.roots.map((root, id) => {
    const depth = [7, 7, 6, 5, 4, 3][id]!;
    const size = [128, 224, 32, 32, 32, 32][id]!;
    const indices = new Set(transcript.queries.map(q => q % (1 << depth)));
    const leaves: Layer = new Map();
    let nodes = new Map<number, Uint8Array>();
    for (const i of [...indices].sort((a, b) => a - b)) {
      const leaf = read(size);
      leaves.set(i, id === 0 ? limbs(leaf).map(base) : elements(leaf));
      nodes.set(i, keccak_256(concatBytes(Uint8Array.of(0, id), leaf)));
    }
    for (let level = 0; level < depth; level++) {
      const parents = new Map<number, Uint8Array>();
      for (const [i, value] of nodes) {
        if (parents.has(i >> 1)) continue;
        const other = nodes.get(i ^ 1) ?? read(32);
        const pair = i & 1 ? [other, value] : [value, other];
        parents.set(i >> 1, keccak_256(concatBytes(Uint8Array.of(1, id), ...pair)));
      }
      nodes = parents;
    }
    check(bytesEqual(nodes.get(0)!, root), "Invalid Merkle root");
    return leaves;
  });
  check(cursor === data.length, "Trailing proof bytes");
  return { ...transcript, layers };
}

const powers = [1n];
for (let i = 1; i <= 256; i++) powers.push((powers[i - 1]! * G) % P);
const omega = powers[8]!;
const rows = range(32).map(i => powers[8 * i]!);
const diag = [-2n, 1n, 2n, INV_TWO, 3n, -INV_TWO, -3n, -4n];

function external(row: K[]): K[] {
  const block = row.map((v, i) => {
    const next = row[(i & 4) + ((i + 1) & 3)]!;
    const sum = row.slice(i & 4, (i & 4) + 4).reduce(add, ZERO);
    return add(sum, add(v, scale(next, 2n)));
  });
  return block.map((v, i) => add(scale(v, 2n), block[i ^ 4]!));
}

function internal(row: K[]): K[] {
  const sum = row.reduce(add, ZERO);
  return row.map((v, i) => add(sum, scale(v, diag[i]!)));
}

function horner(coefficients: K[], x: K): K {
  let result = coefficients[coefficients.length - 1]!;
  for (let i = coefficients.length - 2; i >= 0; i--) result = add(mul(result, x), coefficients[i]!);
  return result;
}

function checkOod({ z, ood, commitment, alpha }: Transcript) {
  const row = ood.slice(0, 8);
  const next = ood.slice(8, 16);
  const full = external(row.map((v, i) => seventh(add(v, horner(table.slice(i * 8, i * 8 + 8).map(base), z)))));
  const partial = internal([seventh(add(row[0]!, horner(table.slice(64).map(base), z))), ...row.slice(1)]);
  const diff = (expected: K[]) => next.map((v, i) => sub(v, expected[i]!));
  const residuals = [
    ...row.slice(4), ...diff(external(row)), ...diff(full), ...diff(partial),
    ...commitment.map((c, i) => sub(row[i]!, base(c))),
  ];
  const factor = (i: number) => sub(z, base(rows[i]!));
  const d0 = factor(0);
  const d31 = factor(31);
  const df = product(...[1, 2, 3, 4, 27, 28, 29, 30].map(factor));
  const dp = product(...range(22).map(i => factor(i + 5)));
  const cofactors = [product(d31, df, dp), product(d0, d31, dp), product(d0, d31, df), product(d0, df, dp)];
  const rhs = residuals.map((v, i) =>
    product(alpha[i]!, v, cofactors[i < 12 ? 0 : i < 20 ? 1 : i < 28 ? 2 : 3]!)).reduce(add, ZERO);
  let z32 = z;
  for (let i = 0; i < 5; i++) z32 = mul(z32, z32);
  const lhs = product(d0, d31, df, dp, horner(ood.slice(16), z32));
  check(equal(lhs, rhs), "Invalid OOD identity");
}

function deepFraction({ z, ood, rho, eta }: Transcript, x: K, row: K[], chunks: K[]) {
  const terms = [...row, ...row, ...chunks].map((v, i) => mul(rho[i]!, sub(v, ood[i]!)));
  const a = sub(x, z);
  const b = sub(x, scale(z, omega));
  const atZ = [...terms.slice(0, 8), ...terms.slice(16)].reduce(add, ZERO);
  const shifted = terms.slice(8, 16).reduce(add, ZERO);
  const num = mul(add(ONE, mul(eta, x)), add(mul(b, atZ), mul(a, shifted)));
  return { num, den: mul(a, b) };
}

function checkFolds(t: ReturnType<typeof decodeDeepFriProof>) {
  const { beta, layers } = t;
  function next(r: number, q: number): K {
    if (r === 4) return t.finalConst;
    const half = 64 >> r;
    return layers[r + 2]!.get(q % half)![q >= half ? 1 : 0]!;
  }
  for (const [q, row] of layers[0]!) {
    const chunks = layers[1]!.get(q)!;
    const x = base(7n * powers[q]!);
    const a = deepFraction(t, x, row.slice(0, 8), chunks.slice(0, 7));
    const b = deepFraction(t, sub(ZERO, x), row.slice(8), chunks.slice(7));
    const left = product(scale(x, 2n), next(0, q), a.den, b.den);
    const right = add(product(add(x, beta[0]!), a.num, b.den), product(sub(x, beta[0]!), b.num, a.den));
    check(equal(left, right), "Invalid DEEP fold");
  }
  for (let r = 1; r <= 4; r++) {
    for (const [q, pair] of layers[r + 1]!) {
      const a = pair[0]!;
      const b = pair[1]!;
      let invX = (INV_OFFSET * powers[256 - q]!) % P;
      for (let j = 0; j < r; j++) invX = (invX * invX) % P;
      const folded = scale(add(add(a, b), scale(mul(beta[r]!, sub(a, b)), invX)), INV_TWO);
      check(equal(folded, next(r, q)), "Invalid FRI fold");
    }
  }
}

/**
 * Verify the experimental non-ZK preimage proof. Openings can reveal the witness.
 * This does not verify SLH-DSA signatures. Never use it alone for authorization.
 */
export function verifyDeepFri(statement: DeepFriStatement, proof: BytesLike): boolean {
  try {
    const decoded = decodeDeepFriProof(statement, proof);
    checkOod(decoded);
    checkFolds(decoded);
    return true;
  } catch (error) {
    if (error instanceof CodecError) return false;
    throw error;
  }
}
