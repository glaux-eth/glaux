# Poseidon2-8 Goldilocks DEEP-ALI and deduplicated Merkle FRI

> **Status.** glaux is an unaudited reference implementation. Release `v0.9.0` (2026-12-14) is an unbroadcast candidate for the local test bench only, keeping the core contracts, their `codehash.lock` entries, and `deploy/glaux-k1-testnet-candidate.json` frozen at the `v0.6.0` (`d7dfcb46`) unaudited baseline (`canonical: false`). The raw candidate manifest omits `chains`. The SDK normalizes it to `chains: {}`. The expanded opt-in `src/modules/` suite is locked with `canonical: false`. Do not use the candidate to hold real funds.

**Experimental, non-zero-knowledge preimage STARK.** Published trace openings can
reveal the witness. Sixteen distinct trace pairs suffice to interpolate all
eight columns and recover w at X = 1. Anyone who recovers it can prove another header. This proof
does not verify SLH-DSA signatures. Never use it alone for authorization.
The [Solidity verifier](../src/modules/Poseidon2DeepFriBatchVerifier.sol),
[Python reference](../scripts/stark/deep_fri_verify.py) and SDK use the same
protocol. No security level or deployment is claimed.

## Statement and encodings

The verifier pins a 32-byte target commitment C, a query count in 8..128 and
a grinding cost in 0..24 bits. C contains four field elements. The witness w
contains four field elements such that the first four outputs of
`Poseidon2(w || 0 || 0 || 0 || 0)` equal C. The verifier address and
`publicInputsHash` enter the initial transcript. One can choose C before computing
a CREATE2 address and reuse that verifier for any number of batch headers.
Each header requires its own proof.

All integers are unsigned big-endian. Reject every field limb at least
p = 0xffffffff00000001. The base field is Goldilocks. The extension K has
u² = 7, with 7^((p−1)/2) = −1 modulo p. Encode a + bu as
`a[8] || b[8]` on the wire and `a | (b << 64)` in a packed arithmetic word.
Use concatenation without padding or length prefixes throughout.

## Trace and quotient

Let g = 7^((p−1)/256) = 13797081185216407910 and ω = g⁸. Interpolate the eight
trace columns T at ωⁱ for rows 0..31, each of degree below 32. Evaluate on
xⱼ = 7gʲ for j = 0..255 in natural order. The blowup is eight.

Use the width-8 constants and known answer from
[Plonky3 at 4faefa94](https://github.com/Plonky3/Plonky3/blob/4faefa94a1b58c5693e7f1151034e23cd1d4cec6/goldilocks/src/poseidon2.rs).
For E, apply the circulant matrix with first row (2,3,1,1) and successive
right rotations to each block of four lanes. Add the sum of the two resulting
blocks to each block. For I, add the sum of all inputs to each input scaled
by its diagonal entry (−2,1,2,1/2,3,−1/2,−3,−4).

Write T′ = T(ωX). Enumerate these 32 scalar residuals A in order, lanes ascending.

| Indices | Active rows S | Residual |
| --- | --- | --- |
| 0..3 | 0 | T lanes 4..7 |
| 4..11 | 0 | T′ − E(T) |
| 12..19 | F = 1..4 and 27..30 | T′ − E((T + cF)⁷), power per lane |
| 20..27 | R = 5..26 | T′ − I((T₀ + cP)⁷, T₁, …, T₇) |
| 28..31 | 31 | T lanes 0..3 minus C |

The initial mix has no constants or S-box. Interpolate each full-round lane
on F only and the partial constant on R only. The [generator](../scripts/stark/poseidon2_goldilocks.py)
packs eight polynomials of eight coefficients in lane order, then one of 22,
all in ascending powers. The 86 limbs occupy 688 bytes. Evaluate in reverse
order by Horner's rule with 77 extension multiplications.

For each set S, Z_S(X) is the product of X − ωⁱ over i in S. Compute
Q = Σᵢ αᵢ Aᵢ / Z_Sᵢ on the coset and interpolate. The full-round numerator
has degree at most 217 and loses eight degrees. The partial term loses 22.
Require coefficients 210..255 to vanish. Split Q into seven consecutive
32-coefficient chunks, Q(X) = Σₖ X^(32k) Qₖ(X), starting with k = 0.

## Transcript

Let h be Keccak-256 and A(s,t,m) = h(byte(t) || s || m). Derivations leave s
unchanged. An absorption replaces s with A(s,t,m). Use one byte per tag,
index, query count and grinding cost. Hash the ASCII program label.

```text
constantsDigest = h(packed coefficients)
                = 034e21c85030895970f9aa68741b1bc498b99d39096b3675ef4d2a1fd1a1c6e6
programId = h("glaux.poseidon2.deepfri.v1" || constantsDigest)
          = 59809b8ba75cb6490abbe55e3871f3f52a338d0b2de4f89a55bee270dbe26b30
s = h(programId || verifierAddress[20] || publicInputsHash[32] ||
      targetCommitment[32] || numQueries || grindingBits)
```

For challenge (t,i) take rⱼ = uint256(A(s,t,byte(i) || byte(j))) for j = 0,1.
The coordinates are r₀ mod p and r₁ mod p. For z and η use
1 + (r₁ mod (p−1)) as the imaginary coordinate, without retries.

| Absorb tag | Message | Then derive (tag, indices) |
| --- | --- | --- |
| 2 | Trace root | α (16, 0..31) |
| 3 | Quotient root | z (17, 0) |
| 4 | All 368 out-of-domain (OOD) bytes | ρ (18, 0..22), η (19, 0), β₀ (20, 0) |
| 5 | byte(r) followed by FRI root r, for r = 1..4 | βᵣ (20, r) immediately after each root |
| 6 | Final extension constant | Check the nonce |
| 8 | Nonce, eight bytes | Sample queries |

Require the top grindingBits bits of A(s,7,nonce) to be zero before tag 8.
The deterministic prover takes the first passing nonce starting at zero.
After tag 8 take uint256(A(s,9,byte(j))) & 127 for j from zero to
numQueries − 1. Sampling is with replacement.

## Proof layout and authentication

| Offset | Bytes | Contents |
| --- | --- | --- |
| 0 | 64 | Trace root, quotient root |
| 64 | 128 | T(z) |
| 192 | 128 | T(ωz) |
| 320 | 112 | Q₀(z)..Q₆(z) |
| 432 | 128 | FRI roots 1..4 |
| 560 | 16 | Final constant |
| 576 | 8 | Nonce |
| 584 | Variable | Six multiproofs in layer order |

Each leaf concatenates the values at x then −x. For FRI round r the point
of pair i is (7gⁱ)^(2^r). Trace and quotient use r = 0.

| Layer ID | Depth | Leaf bytes | Values per point |
| --- | --- | --- | --- |
| 0 | 7 | 128 | Eight base trace lanes |
| 1 | 7 | 224 | Seven extension quotient chunks |
| 2..5 | 6,5,4,3 | 32 | One extension value from round 1,2,3,4 respectively |

Hash leaves as `h(0x00 || byte(id) || leaf)` and parents as
`h(0x01 || byte(id) || left || right)`. For depth d project each query modulo
2^d and read the unique leaves in ascending order. At each level process
occupied indices in ascending order. Merge present siblings once. For a
missing sibling read one 32-byte hash. Even indices are left children.
Repeat on parents to the root and compare it with the header. There are no
counts, flags or indices in the proof. Reject truncation and require exact
consumption after the sixth tree.

## Division-free checks

At z compute d₀ = z − 1, d₃₁ = z − ω³¹, dF = Z_F(z), dR = Z_R(z).
Let Z be their product. M_S is the product of the other three factors,
formed directly. Require Z Σₖ z^(32k) Qₖ(z) = Σᵢ αᵢ Aᵢ(z) M_Sᵢ.

Use the 23 OOD claims in wire order. Their polynomials fᵢ are the eight
trace columns twice and the seven chunks. Indices 8..15 use point ωz,
all others z. Let Bₐ(X) sum ρᵢ(fᵢ(X) − fᵢ(a)) over claims at a.
Both trace copies use the same opened trace at X.

```text
Den(X) = (X − z)(X − ωz)
N(X)   = (1 + ηX)((X − ωz) B_z(X) + (X − z) B_ωz(X))
D(X)   = N(X) / Den(X)
```

D has degree below 32. For every unique round-zero pair check the
authenticated value v₁ at x² by cross multiplication.

```text
2x v₁ Den(x) Den(−x) = (x + β₀) N(x) Den(−x) + (x − β₀) N(−x) Den(x)
```

For r = 1..4, given the pair (a,b) at index i, compute
invX = (2635249152773512046 · g^(256−i))^(2^r) modulo p. Require the next
value to equal (a + b + βᵣ(a − b) invX) · 9223372034707292161.
For r = 0..3 select the next leaf at i modulo (64 >> r), taking its second
value if i ≥ (64 >> r). Round four compares against the one constant for
all eight final points. The verifier needs no field inversions.

## Reproduction and sizing

Use `python scripts/stark/deep_fri_prover.py HASH --address ADDRESS --witness W --queries 16 --grinding-bits 0 --hex`
with hex inputs of 32, 20 and 32 bytes respectively. Use `--json` for the derived
target, proof and transcript. Run `python scripts/stark/deep_fri_prover.py --write-vectors` to rebuild
[the vectors](../test/vectors/stark/stark-deep-fri.json). Each compact negative
case replaces `remove` bytes at `offset` in valid proof `base` with `insert`.
The authenticated negatives include complete proofs with fresh openings.
Use `verifyDeepFri(statement, proof)` in the SDK for all checks.
`deriveDeepFriTranscript` reads the header and `decodeDeepFriProof` also
authenticates the trees. Neither alone checks the proof equations.

Run `python scripts/stark/benchmark_deep_fri.py --json` for deterministic
sizes. The v0.9.0 baseline uses a 176-byte header and 896 bytes per query. The experimental format pays 584 bytes plus unique leaves
and missing siblings. The envelope maximizes occupied nodes at each depth
and bounds proof-only calldata at 16 and 40 gas per byte, excluding ABI,
execution and transaction overhead. The 384- and 512-bit projections widen
all roots and sibling hashes for sizing only. The protocol uses 256-bit hashes.

## Local measurements

Foundry 1.7.1 and solc 0.8.28 produced the same bytecode on Prague and Osaka
with the legacy pipeline, 10,000 optimizer runs and metadata hash disabled.
The runtime occupies **11,225 B** of the 24,576 B EIP-170 limit. Creation
code is 11,665 B. The three ABI constructor words bring the [tested initcode](../test/size/GlauxSize.t.sol)
to **11,761 B** of the 49,152 B EIP-3860 limit. The lock records the compiler
artifact. An aggregator pins the actual runtime hash after deployment with
the chosen target, query count and grinding cost.

| Queries | Grinding bits | Call | Proof bytes | Prague gas | Osaka gas |
| ---: | ---: | --- | ---: | ---: | ---: |
| 16 | 0 | `verifyProof` | 11,496 | 1,136,302 | 1,136,302 |
| 16 | 8 | `verifyProof` | 9,960 | 1,019,526 | 1,019,526 |
| 32 | 4 | `verifyProof` | 17,512 | 1,734,423 | 1,734,423 |
| 16 | 0 | `submitBatch` | 10,792 | 1,104,072 | 1,104,072 |
| 16 | 8 | `submitBatch` | 10,120 | 1,062,071 | 1,062,071 |
| 32 | 4 | `submitBatch` | 17,160 | 1,770,558 | 1,770,558 |

Gas is the successful call frame from an isolated trace. It excludes transaction
intrinsic gas, calldata charges and later EntryPoint execution. The largest
registration frame is well below the EIP-7825 cap of 16,777,216 gas.
The [direct calls](../test/modules/Poseidon2DeepFriBatchVerifier.t.sol)
use golden vectors 0, 1 and 2. Vector 3 verifies a second header on the same
16-query, zero-grinding deployment in 1,066,046 gas. The [registration tests](../test/modules/Poseidon2DeepFriIntegration.t.sol)
prove a different header built from two actual operations. Different query
collisions and shared siblings change the work per proof, so subtracting the
two rows for a parameter set does not measure aggregator overhead.

Rebuild the [integration and mutation fixtures](../test/vectors/stark/stark-deep-fri-integration.json)
with `python -m scripts.stark.solidity_deep_fri_vectors`. After building both
profiles, inspect the successful frames with the following commands.

```sh
forge test --offline --isolate --match-path 'test/modules/Poseidon2DeepFri*.t.sol' -vvvv
FOUNDRY_CONFIG=foundry.osaka.toml forge test --offline --isolate --out out-osaka --cache-path cache/osaka --match-path 'test/modules/Poseidon2DeepFri*.t.sol' -vvvv
```
