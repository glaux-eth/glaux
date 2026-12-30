# Quorum Independence, Vote Non-Transferability, and `r`-Value Analysis

This internal pre-audit security analysis addresses two standing questions in the frozen `v0.6.0` core (`GlauxAccount`, `GlauxCold`, `GlauxChecks`, `GlauxEntry`, `GlauxSlhVerifier`, `P256Verifier`, the k1 testnet baseline for release `v0.15.0`); the analysis is published internally while independent external review remains open (see [README.md](../README.md#operational-limits) and [SECURITY.md](../SECURITY.md#out-of-scope-and-declared-limits)):

1. Re-examination of the evaluated-and-not-adopted pairwise cross-signature `r`-value comparison ([Specification §10.4](spec/spec-part-04.md#104-limits-and-qualification-gates)).
2. Quorum independence, adaptive vote non-transferability across all ten unordered classical key-type pairs, and the exact boundary between on-chain enforcement and mandatory client invariants ([threat model](threat-model.md#correlated-key-quorum-and-third-party-supplied-key-assurance)).

## 1. Cross-signature `r`-value comparison (`kept not adopted`)

**Engineering verdict: keep not adopted.** Checking `r1 != r2` across distinct classical seats within an operation adds gas on every curve execution without stopping any forgery, prevents zero realistic nonce-reuse compromises, and leaves every major RNG failure mode uncovered.

### 1.1 Proof summary (Lemmas L1–L5)

Let an ECDSA signature on curve order $n$ satisfy $r = x(kG) \bmod n$ and $s = k^{-1}(e + r \cdot d) \bmod n$.

- **L1 (Equal `r` implies equal or opposite nonces).** On the same curve (secp256k1 or P-256), $r_A = r_B$ implies $k_B \equiv \pm k_A \pmod n$ up to the negligible $x(R) \ge n$ wrap event ($\approx 2^{-128}$). Low-$s$ normalization on secp256k1 (`src/lib/GlauxVerify.sol:133-134`) and P-256 acceptance of $n - s$ (`src/lib/GlauxVerify.sol:29`) hide the sign of $k$.
- **L2 (Shared nonce across two seats publishes an affine key relation).** Because per-seat framing ensures $e_A \ne e_B$, two valid signatures sharing $k_B \equiv \pm k_A \pmod n$ yield $s_A k \equiv e_A + r d_A$ and $\pm s_B k \equiv e_B + r d_B \pmod n$. Eliminating $k$ produces a public affine relation $d_B \equiv a \cdot d_A + b \pmod n$. An external observer with zero keys faces three unknowns in two equations and gains zero discrete-log advantage; any holder of $d_A$ immediately computes $k$ and recovers $d_B$ (pinned for secp256k1 in [`CorrelatedKeyAndDelayedDelivery.t.sol`](../test/assurance/CorrelatedKeyAndDelayedDelivery.t.sol) and for P-256 in [`QuorumIndependenceMatrix.t.sol`](../test/assurance/QuorumIndependenceMatrix.t.sol)).
- **L3 (An on-chain check executes too late).** The contract only sees `(sig0, sig1)` after both signatures have traversed the co-signing channel, aggregator, relayer or bundler, and mempool. A reverted transaction still publishes its calldata. A co-seat holder who extracts $d_B$ off-chain signs a fresh operation with a fresh nonce, which an on-chain `r1 != r2` check never sees.
- **L4 (An on-chain check misses all realistic RNG failures).** Comparing `r1 != r2` within one transaction only detects $k_B \equiv \pm k_A$ inside the same operation. It misses:
  - same-seat nonce reuse across two different operations (which immediately leaks that seat's secret key to any public observer);
  - affine-related nonces $k_B \equiv \alpha k_A + \beta \pmod n$ from a flawed PRNG ($r_A \ne r_B$, identical co-seat key extraction);
  - biased or partially leaked nonces vulnerable to lattice attacks;
  - nonce reuse across different accounts or protocols;
  - **cross-curve shared integer nonce**: reusing the same integer $k < \min(N_{\text{P256}}, N_{\text{k1}})$ across a P-256 seat and a secp256k1 seat produces unrelated $r_{\text{P256}} \ne r_{\text{k1}}$, yet knowing one seat's key recovers $k$ over $\mathbb{Z}$ and immediately extracts the other seat's key (pinned in [`QuorumIndependenceMatrix.t.sol`](../test/assurance/QuorumIndependenceMatrix.t.sol)).
- **L5 (No 1-seat insider forging advantage).** Assume an adversary controls seat $A$ and an honest seat $B$ signs only approved messages with independent nonces. Omitting `r1 != r2` gives the adversary zero advantage in producing a valid signature for seat $B$ on any unapproved operation under standard ECDSA EUF-CMA.

### 1.2 Client-layer mitigation

The only layer able to act before a leaked signature is published is the off-chain signing coordinator or wallet aggregator. Co-signing clients should compare signature `r` values across collected votes (and against recent local signatures) and abort with a prominent RNG-failure alert before broadcasting if a collision is detected ([Specification §10.5](spec/spec-part-04.md#105-client-and-contract-obligations)).

## 2. Ten-pair adaptive vote non-transferability and domain separation

Every classical seat holds one of four closed key kinds (`src/lib/GlauxConstants.sol:26-29`): `1` (`P256_RAW`), `2` (`P256_WEBAUTHN`), `3` (`SECP256K1_RAW`), and `4` (`SECP256K1_EIP712`). Each voter signs its own slot-bound message (`voterIndex`, `voterSlotHash`), separated from candidate proofs of possession (`GlauxBirth`, `GlauxConfig`) and across all four surfaces (`SEL_SPEND`, `SEL_CONFIG` ops `1..5`, `validateUserOp`, `isValidSignature`).

### 2.1 Prefix-free envelope and typehash separation

- **Kinds `1` and `3`** verify directly over the 54-byte preimage `0x19 0x00 || account || structHash` (`src/lib/GlauxDigest.sol:30-36`), where `structHash = keccak256(abi.encode(VOTE_TYPEHASH, d_F, voterIndex, voterSlotHash))`.
- **Kind `4`** verifies over the 66-byte EIP-712 preimage `0x19 0x01 || domainSeparator(account) || structHash` (`src/lib/GlauxDigest.sol:147-153`), using role-specific `*Vote` typehashes (`GlauxSpendVote`, `GlauxConfigVote`, `GlauxModuleConfigVote`, `GlauxReserveConfigVote`, `GlauxUserOpVote`, `GlauxMessageVote`) that include `voterIndex` and `voterSlotHash`.
- **Kind `2`** verifies over `sha256(authenticatorData || sha256(clientDataJSON))` (`src/lib/GlauxVerify.sol:85-124`), where `clientDataJSON` begins with `'{"type":"webauthn.get","challenge":"'` followed by the fixed 43-character base64url encoding of the 32-byte `vote_A` digest and `'",'`, enforcing `UP | UV` (`0x05`) and injective challenge decoding.
- All 21 operational typehashes (`src/lib/GlauxConstants.sol:49-51`, `60-96`, `137-138`, including `UPGRADE_TYPEHASH` and `PQRESERVEKEY_TYPEHASH`) and the separate `DOMAIN_TYPEHASH` (`src/lib/GlauxConstants.sol:97`) are pairwise distinct and pinned by test.

### 2.2 Complete ten-pair matrix (`i0 < i1`)

| Pair | Verified backend messages | Same material blocked? | Required break to transfer a vote |
|---|---|---|---|
| `(1, 1)`, `(3, 3)` | Distinct `vote_A` (`keccak256` with distinct `(i, slotHash)`) | Yes (`sameKey`, before backend) | `keccak256` collision $\bmod n$ |
| `(4, 4)` | Distinct EIP-712 `*Vote` structs (`0x1901`) | Yes (`sameKey`, before backend) | `keccak256` collision $\bmod n$ |
| `(2, 2)` | Distinct WebAuthn challenges (`sha256` over fixed 43-char base64url) | Yes (`sameKey`, before backend) | `sha256` collision $\bmod n$ |
| `(1, 2)` | `keccak256` (`vote_A`) vs `sha256(authData \|\| sha256(cdj))` | Yes (twin P-256 blocked before backend) | Cross-hash collision `keccak256(X) == sha256(Y) mod N_P256` |
| `(3, 4)` | 54-byte `0x1900` vs 66-byte `0x1901` | Yes (twin secp256k1 blocked before backend) | `keccak256` collision $\bmod N_{\text{k1}}$ |
| `(1, 3)`, `(1, 4)`, `(2, 3)`, `(2, 4)` | Disjoint curves (64-byte P-256 vs 20-byte secp256k1) | Structurally disjoint | EUF-CMA forgery on the target curve |

### 2.3 Explicit cryptographic assumptions and SLH-DSA `PqPair`

- **Hash reduction modulo $N_{\text{P256}}$.** For P-256, $2^{256} - N_{\text{P256}} \approx 2^{224}$, so a signature valid on digest $h < 2^{256} - N_{\text{P256}}$ also verifies on $h + N_{\text{P256}}$. `GlauxVerify.p256` rejects $e \in \{0, N_{\text{P256}}\}$ (`src/lib/GlauxVerify.sol:36`), eliminating zero-digest forgeries; collision resistance is assumed over $H(\cdot) \bmod N_{\text{P256}}$ (generic cost $\approx 2^{128}$).
- **Canonical P-256 coordinates.** `sameKey` and `_twinHash` compare raw 64-byte `(x, y)` encodings (`src/lib/GlauxCodec.sol:306-308`, `src/GlauxChecks.sol:408-419`). Both `0x100` (EIP-7951 / RIP-7212) and the pinned `P256Verifier` enforce $x < p$ and $y < p$ (`lib/p256-verifier/src/P256Verifier.sol:81`, `103-109`), preventing non-reduced coordinate aliases $(x + p, y)$ from passing verification or bypassing `sameMaterial`.
- **Why SLH-DSA `PqPair` needs no per-seat wrapper.** `_requirePqPair` (`src/GlauxChecks.sol:569-579`) verifies two distinct `SLH-DSA-SHA2-128s` keys (`pair.a.index < pair.b.index`, `a != 0`, `b != 0`, `a != b`, `keyId(pk) == id`) against the same 32-byte operation digest. This is sound because FIPS 205 Pure `SLH-DSA-SHA2-128s` hashes all 32 bytes of `pk = PK.seed || PK.root` inside `H_msg` (`src/GlauxSlhVerifier.sol:55`) and `pqRoot` commits unique non-zero `keyIds`, binding both the key and its slot index into the signature. Clients should still generate independent 16-byte `PK.seed` values per device to avoid multi-target tweakable-hash degradation.

## 3. On-chain security theorem and impossibility boundary

### 3.1 On-chain quorum security theorem

Let an anchored account $A$ hold the high 192 bits of configuration commitment $c$. Assume an adversary controls the secret keys of a subset $S$ of classical seats spanning at most one key-material equivalence class (counting twin kinds `1 <-> 2` and `3 <-> 4` as one class) and obtains signatures from honest seats $j \notin S$ only on operations those honest seats approve. Then the probability that $A$ accepts an operation $\text{op}^*$ (spend, configuration change, ERC-4337 `UserOperation`, or ERC-1271 message) without an honest seat $j \notin S$ signing its exact slot-bound vote is bounded by:

$$\sum_{j \notin S} \text{Adv}^{\text{EUF-CMA}}_{\text{kind}_j} + \text{Adv}^{\text{CR}}(\text{keccak} \bmod n) + \text{Adv}^{\text{CR}}(\text{sha256} \bmod N_{\text{P256}}) + \text{Adv}^{\text{cross}}(\text{keccak} \equiv \text{sha256} \bmod N_{\text{P256}}) + \text{Adv}^{\text{bind}_{192}}(c)$$

**Proof sketch.** By 192-bit commitment binding (`src/lib/GlauxCommit.sol:58-60`), any accepted opening matches the committed slot hashes. Because `sameKey` rejects identical key material across sibling kinds before signature verification (`src/GlauxChecks.sol:430`), at least one revealed voter $j \notin S$ holds an honest key. Because the digest and encoding map from `(surface, op*, voterIndex, voterSlotHash)` to the verified backend message is injective (Section 2), the accepted signature $\sigma_j$ either came from an honest approval of $\text{op}^*$ or breaks EUF-CMA of seat $j$'s signature scheme.

### 3.2 Information-theoretic impossibility for correlated keys

No on-chain verifier—stateless or stateful, even with proofs of possession—can distinguish two independently generated keys $(d_1, d_2)$ from two algebraically related keys $d_2 = (a \cdot d_1 + b) \bmod n$ with a secret uniform offset $b$ (or BIP-32 siblings derived from one master seed) held by a single party that signs honestly with fresh nonces.

**Proof.** Fix $a \in \mathbb{Z}_n^*$ and $d_1 \in \mathbb{Z}_n^*$, and sample $b$ uniformly from $\mathbb{Z}_n \setminus \{-a d_1 \bmod n\}$ (so that $d_2 \ne 0$ is a valid key). The map $b \mapsto (a d_1 + b) \bmod n$ is a bijection from that set onto $\mathbb{Z}_n^*$, so $d_2$ is uniform on $\mathbb{Z}_n^*$ and independent of $d_1$, exactly as for independently generated keys (equal material, $d_2 = d_1$, occurs with the same probability $1/(n-1)$ in both cases and is refused on chain). Because every proof of possession (`GlauxBirth`, `GlauxConfig`) and every vote uses independent fresh nonces, the joint transcript of public keys, proofs of possession, and signatures has total variation distance $\Delta = 0$ from independently generated keys (or computational distance bounded by PRF security for secret seed derivations). Keyless rogue-key transplants ($Y = a Q + b G$ without knowing $d_Y$) are blocked by per-seat vote framing and PoP ([Specification §11.2](spec/spec-part-04.md#112-signature-validators)); known-secret correlation remains an irreducible off-chain invariant ([threat model](threat-model.md#correlated-key-quorum-and-third-party-supplied-key-assurance)).

### 3.3 Rotation salt freshness against third-party grinding

At birth, `salt` is fixed to zero and clients mitigate grinding against the 160-bit `CREATE2` address by generating at least one honest key after receiving every third-party key ([threat model](threat-model.md#correlated-key-quorum-and-third-party-supplied-key-assurance)). On subsequent configuration changes (`REPLACE`, `ADD`, `INIT_RESERVE`, `OP_SET_MODULE`), clients should sample `newSalt` uniformly **after** receiving any third-party key, reserve fingerprint, or module triple so an untrusted supplier cannot grind inputs against the 192-bit commitment.

## 4. Verification matrix

| Property | Regression / invariant suite |
|---|---|
| Equal material rejected before backend (`1 <-> 2`, `3 <-> 4`), high-$s$ / out-of-range scalars, zero-digest forgeries (`1`, `3`), `updateNonce` ordering, calldata truncation/bit-flip fuzz | [`test/assurance/PreAuditSecurityAssurance.t.sol`](../test/assurance/PreAuditSecurityAssurance.t.sol) |
| Correlated secp256k1 seats (`n = 3, 4`), secp256k1 shared-nonce co-seat and same-seat recovery, parity twin & swapped votes, delayed cross-network delivery, pruned-history ABA replay | [`test/assurance/CorrelatedKeyAndDelayedDelivery.t.sol`](../test/assurance/CorrelatedKeyAndDelayedDelivery.t.sol) |
| Exhaustive 10-pair matrix across `spend` / `config` (`REPLACE`, `OP_SET_MODULE`) / `validateUserOp` / `isValidSignature`, cross-surface & PoP non-transferability, WebAuthn-vs-raw-P256 domain separation & `forgedZeroDigest(2, 4)`, out-of-range and non-reduced alias P-256 coordinates (`x >= p`, `y >= p`, `0 + p`, `1 + p`), all 21 operational typehashes plus `DOMAIN_TYPEHASH`, P-256 shared-nonce / cross-curve / affine-nonce recovery, algebraic rogue-key transplant, correlated-key boundary, SLH-DSA `PqPair` non-transferability, and stateful honest-oracle quorum invariant | [`test/assurance/QuorumIndependenceMatrix.t.sol`](../test/assurance/QuorumIndependenceMatrix.t.sol) |
