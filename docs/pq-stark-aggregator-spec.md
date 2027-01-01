# Transparent STARK aggregator for post-quantum daily authorization

**Aggregator contract and proposed proof system in release `v0.15.0`.** The release includes the local, undeployed k2 core. The live testnet core remains `v0.6.0` (k1, `d7dfcb46`).
`StarkBatchAggregator` is implemented in
[`src/modules/StarkBatchAggregator.sol`](../src/modules/StarkBatchAggregator.sol) and the
[standalone daily module](../src/modules/GlauxPqDailyModule.sol) uses a different
[signature format](#daily-module-integration). Both are
opt-in, OFF by default and locked in `codehash.lock` with `canonical: false`.
No transparent STARK verifier, proof program or parameter set is qualified,
and no network is qualified for this protocol. The batch cost figures are `analytical-model` estimates.

The opt-in [`GlauxStarkDailyValidator`](../src/modules/GlauxStarkDailyValidator.sol)
checks enrollment and the account threshold before returning the pinned aggregator.
The experimental [`TransparentFriBatchVerifier`](../src/modules/TransparentFriBatchVerifier.sol)
checks Goldilocks FRI proximity and boundary openings. The [Python prover](../scripts/stark/fri_batch_prover.py)
can produce a proof for any header. Proof-of-work grinding adds computational cost.
SLH-DSA signature verification remains outside this proof. The
[benchmark](../scripts/stark/benchmark_fri_params.py) models verification gas from
measurements at 16 and 32 queries.

The experimental [`Poseidon2DeepFriBatchVerifier`](../src/modules/Poseidon2DeepFriBatchVerifier.sol)
checks a Poseidon2 preimage over Goldilocks with DEEP-ALI and five FRI folds.
Its [protocol and local measurements](poseidon2-deep-fri.md) cover the work on
[#7](https://github.com/glaux-eth/glaux/issues/7) and
[#8](https://github.com/glaux-eth/glaux/issues/8). The transcript binds the
header to the verifier address and a fixed target. The proof reveals trace
openings that can expose the preimage. It checks no SLH-DSA signatures.
**Never use it alone for authorization.**

The experiments expose `verifyExperimentalProximityProof` and
`verifyExperimentalPreimageProof` respectively. Neither implements
`IStarkBatchVerifier.verifyProof(bytes32,bytes)` (`0x48203b07`).
Only the integration tests use mock bridges to exercise batch registration.

### Contract constants and deployment settings

| Constant | Value | Meaning |
|---|---|---|
| `HEADER_VERSION` | `1` | Required `BatchHeader.version` |
| `MAX_BATCH_SIZE` | `1 << 16` (`65,536`) | Largest `opCount`, so the Merkle depth is at most 16 |
| `MAX_BATCH_TTL` | `7 days` | Upper bound of the registration window for `validUntil` |
| `SCHEME_ID` | `uint8` immutable | `1` selects Pure SLH-DSA-SHA2-128s with an empty context. `3` selects experimental P2SPX-C-GL8-128s. `2` stays reserved for leanSPHINCS. All values except `1` and `3` are rejected |
| `SIG_PREFIX_LENGTH` | `uint256` immutable initialized from `uint256 sigPrefixLength_` | Length in bytes of the opaque leading prefix before the canonical per-operation signature body |

[`src/modules/StarkBatchAggregator.sol`](../src/modules/StarkBatchAggregator.sol) is authoritative
for these settings. Its sixth constructor argument, `uint8 schemeId_`, pins one scheme
for the lifetime of the deployment. The deployer must pair that scheme with the matching
verifier and `PROGRAM_ID`. Every operation commits to its scheme in the leaf. The header
and public input encoding stay unchanged.

`GlauxStarkDailyValidator(address aggregator, bytes32 aggregatorHash)` checks the
aggregator code hash and the 60-byte prefix, then reads `AGGREGATOR.SCHEME_ID()` once.
It rejects unsupported values and stores the result in its own immutable `SCHEME_ID`.
A mismatched signature returns `SIG_VALIDATION_FAILED` at the account and raises
`UnsupportedScheme` at the aggregator.

## 1. Scope and status

Two reserve proof entries occupy 15,778 B in total. Each SLH-DSA-SHA2-128s signature
costs roughly 0.8 M gas to verify on chain ([reference corpus](pq-aa-matrix.md#scenarios-and-public-mempool-limits)).
That suits rare reserve operations. It does not suit everyday spending. This specification
moves signature verification off chain into a transparent, hash-based STARK and leaves one
proof verification per batch on chain. Each operation carries a Merkle path and the metadata needed to check membership.

The design has three parts.

1. An off-chain prover checks every witness signature and proves the batch with a
   transparent hash-based proof system, for example FRI-based Plonky3, circle-STARK Stwo,
   WHIR or leanVM.
2. A permissionless `StarkBatchAggregator` verifies the proof once and records the batch root.
   It implements the ERC-4337 EntryPoint v0.7 `IAggregator` interface.
3. An account-side validator must authorize the keys, enforce policy and return the
   aggregator address and batch expiry. The `Glaux7579Adapter` `1.1.0` integration
   test uses a mock validator and a mock proof verifier.

The frozen two-key SLH-DSA reserve, `MIGRA` and built-in `pqSpend` stay exactly as specified
in [§6](spec/spec-part-02.md#6-post-quantum-reserve). The aggregator is a daily companion and
never replaces reserve authority. If the prover, the aggregator or a bundler is unavailable,
the holder keeps the native two-key path ([post-quantum design](post-quantum.md)).

## 2. Canonical batch commitment and public inputs

Operation, signature, and batch-header commitments below use Keccak-256 over canonical `abi.encode`
with a fixed type tag in the first word. Binary Merkle tree nodes use fixed-width packed byte
concatenation (`abi.encodePacked` of `0x00` + `bytes32` leaf, `33` bytes; `0x01` + two `bytes32`
children, `65` bytes), and signer key commitments hash raw public-key bytes (`keccak256(pk_i)`).
Keccak-256 keeps on-chain recomputation inside one native opcode, and the prover reproduces the
exact same byte encodings inside its circuit.

```text
OP_TAG     = keccak256("glaux.stark.op.v1")
HEADER_TAG = keccak256("glaux.stark.header.v1")
SIG_TAG    = keccak256("glaux.stark.sig.v1")
```

### Operation commitment

```solidity
struct OpCommitment {
    bytes32 userOpHash;  // EntryPoint v0.7 getUserOpHash(op); binds chainId, EntryPoint and every non-signature field
    address sender;
    uint256 nonce;
    uint8   schemeId;    // 0x01 = SLH-DSA-SHA2-128s, 0x02 reserved, 0x03 = P2SPX-C-GL8-128s
    uint8   signerCount; // 1 or 2, fixed by the account validator
    bytes32 keySetHash;  // keccak256(abi.encode(bytes32[] keyIds)) in ascending signer order
}

opLeaf = keccak256(abi.encode(OP_TAG, userOpHash, sender, nonce, schemeId, signerCount, keySetHash))
```

Each signer key `i` signs the 32-byte digest `opDigest = keccak256(abi.encode(SIG_TAG, userOpHash, keySetHash))`.
For SLH-DSA use Pure SLH-DSA-SHA2-128s with an empty context, as for the reserve
([signature format](post-quantum.md#signature-scheme-and-fixed-format)). The circuit must
enforce all of the following for every leaf.

- `keccak256(pk_i) == keyIds[i]` for each signer, with `keyIds[0] != 0` and strictly ascending `keyIds`.
- `verify(schemeId, pk_i, opDigest, sig_i)` succeeds under the exact parameter set named by `schemeId`.
- `signerCount` equals the number of signers, and `keySetHash` matches the ordered `keyIds`.

`userOpHash` excludes `userOp.signature`, so the per-operation Merkle path carried there
creates no circular dependency. Do not reuse daily keys as reserve keys. A reserve
signature and a daily signature live in different domains and different custody tiers.

### Merkle batch root

`MerkleBatchRoot` is a binary Keccak-256 tree over the leaves in batch order, with
domain-separated leaf and inner nodes.

```text
leafNode(i) = keccak256(0x00 || opLeaf_i)
inner       = keccak256(0x01 || left || right)
padding     = bytes32(0) for indices opCount .. 2^depth - 1
depth       = ceil(log2(opCount)), 1 <= opCount <= 65,536
```

Pad only the leaf level. Hash every pair at every level, including `inner(0, 0)`
for adjacent padding words. A single leaf has an empty path and its leaf node
is the root. The [cross-language tests](../sdk/test/cross-language.test.ts)
compare every sibling for 1 through 10 and 50 operations.

The SDK and Python tree builders reject repeated operation leaves and preserve input order.
The leaf index fixes the left or right position at each level.
A verifier must reject `leafIndex >= opCount` and paths whose length differs from `depth`.

### Batch header and public inputs

```solidity
struct BatchHeader {
    uint32  version;          // HEADER_VERSION = 1
    uint64  chainId;          // must equal block.chainid
    address entryPoint;       // pinned EntryPoint v0.7
    address aggregator;       // address(this) of the verifying aggregator
    uint64  batchSeq;         // At least 1, chosen by the prover
    bytes32 prevHeaderHash;   // Any bytes32 committed by the prover
    uint32  opCount;
    bytes32 merkleBatchRoot;
    uint48  validUntil;       // registered when block.timestamp < validUntil <= block.timestamp + MAX_BATCH_TTL; valid through block.timestamp <= validUntil
    bytes32 programId;        // hash of the pinned AIR or guest program, field, hash and FRI/WHIR parameters
    bytes32 daCommitment;     // availability metadata only (Section 3), zero if no archive is posted
}

headerHash   = keccak256(abi.encode(HEADER_TAG, header))
publicValues = abi.encode(header)   // exactly 352 bytes
publicInputsHash = keccak256(abi.encode(PROGRAM_ID, keccak256(publicValues)))
```

The only public input of the proof is the 32-byte `publicInputsHash(header)`. The aggregator
exposes `publicInputsHash(BatchHeader)` as a view so that the prover, the verifier and third
parties derive the identical value from the canonical header. The header carries `programId`,
so the public input binds the program and parameter set as well as the batch. The aggregator
calls its pinned verifier through one interface:

```solidity
interface IStarkBatchVerifier {
    function verifyProof(bytes32 publicInputsHash, bytes calldata proof) external view returns (bool);
}
```

The verifier must absorb `publicInputsHash` into the Fiat-Shamir transcript before the first
commitment. A proof is valid only for one header, one program and one parameter set. No other
public input exists. In particular, the proof cannot carry per-operation flags that the contract
does not recompute.

The commitment and Merkle PoC suite
[`test/pq-daily/StarkBatchAggregator.t.sol`](../test/pq-daily/StarkBatchAggregator.t.sol) predates
this interface. Its mock verifier still uses the earlier
`verifyBatch(bytes32 programId, bytes publicValues, bytes proof)` draft, which `verifyProof`
replaces. The production suite
[`test/modules/StarkBatchAggregatorProd.t.sol`](../test/modules/StarkBatchAggregatorProd.t.sol)
tests the interface above.

### EntryPoint v0.7 aggregator binding

The aggregator implements the three EntryPoint v0.7 `IAggregator` functions and one
proof-registration call.

```solidity
interface IStarkBatchAggregator /* is IAggregator */ {
    // Deployment settings read by GlauxStarkDailyValidator
    function SCHEME_ID() external view returns (uint8);
    function SIG_PREFIX_LENGTH() external view returns (uint256);

    // Proof verification transaction. Permissionless.
    function submitBatch(BatchHeader calldata header, bytes calldata proof) external returns (bytes32 headerHash);

    // IAggregator (EntryPoint v0.7)
    function validateSignatures(PackedUserOperation[] calldata userOps, bytes calldata signature) external view;
    function validateUserOpSignature(PackedUserOperation calldata userOp) external view returns (bytes memory);
    function aggregateSignatures(PackedUserOperation[] calldata userOps) external view returns (bytes memory);

    // Deterministic helpers shared with provers and clients
    function hashHeader(BatchHeader calldata header) external pure returns (bytes32);
    function publicInputsHash(BatchHeader calldata header) external view returns (bytes32);
    function userOpHash(PackedUserOperation calldata userOp) external view returns (bytes32);
}

// userOp.signature: fixed prefix, then the canonical body
prefix (SIG_PREFIX_LENGTH bytes) ||
abi.encode(bytes32 headerHash, uint32 leafIndex, uint8 schemeId, uint48 validUntil, bytes32[] keyIds, bytes32[] path)
// UserOpsPerAggregator.signature
abi.encode(bytes32 headerHash)
```

The constructor accepts a `uint256 sigPrefixLength_` and stores it in
`uint256 public immutable SIG_PREFIX_LENGTH`. The aggregator skips exactly that many
bytes and decodes the canonical body. A length of zero means the signature starts
with the body. The ERC-7579 adapter test uses a 60-byte prefix. The
[Python codec](../scripts/tools/pq_stark_batch_codec.py) accepts bare signatures
by default. Use `--sig-prefix-length 60` to verify a bundle with adapter envelopes.
The Python codec and SDK support prefixes up to 65,535 bytes. For deployment-specific
verification, pass the pinned scheme as `expected_scheme_id` in Python,
`--expected-scheme-id` on the command line or `expectedSchemeId` in the SDK. With no pin, Python accepts either supported scheme
and requires a single scheme per batch. SDK verification defaults to scheme `1`.

`submitBatch` is a permissionless transaction outside ERC-4337 validation. It checks
the header version, chain, EntryPoint, aggregator and program ID. Each prover chooses
`batchSeq >= 1` and any `prevHeaderHash`. Both fields enter the proof commitment.
There is no global sequence or predecessor check. Concurrent submissions
can use the same sequence number without blocking one another. The root must be nonzero,
`1 <= opCount <= MAX_BATCH_SIZE` and
`block.timestamp < validUntil <= block.timestamp + MAX_BATCH_TTL`.
For an already registered header the aggregator returns its hash immediately,
without verifying the proof, writing storage or emitting another event. Otherwise it checks the verifier's code pin and calls
`IStarkBatchVerifier.verifyProof(publicInputsHash(header), proof)` by static call.
Only a successful call returning exactly the 32-byte ABI encoding of `true` qualifies.
The aggregator records the root, operation count and expiry under `headerHash`,
emits `BatchSubmitted` and returns
`headerHash`. A failed proof writes nothing.

All three hooks use `_verifyPerOp(userOp, expected, bound)` without external calls
or timestamp reads. The helper checks canonical offsets, lengths, integer widths
and the absence of trailing bytes. It requires a registered header, an exact
match to its expiry, `schemeId == SCHEME_ID`, one or two strictly ascending key IDs with `keyIds[0] != 0`,
`leafIndex < opCount` and a path of depth `ceil(log2(opCount))`. It reconstructs
the leaf and verifies membership against the stored root. The local EntryPoint
v0.7 hash excludes the signature. Membership alone does not establish key ownership.
The account validator must check the scheme and keys against the sender's enrolled set.

```text
packed = keccak256(abi.encode(op.sender, op.nonce, keccak256(op.initCode),
    keccak256(op.callData), op.accountGasLimits, op.preVerificationGas,
    op.gasFees, keccak256(op.paymasterAndData)))
userOpHash = keccak256(abi.encode(packed, ENTRY_POINT, block.chainid))
```

- `validateUserOpSignature` verifies one operation and returns the original
  `userOp.signature` unchanged, including the prefix.
- `validateSignatures` requires a nonempty group and an exact 32-byte
  `abi.encode(headerHash)`. Every operation must belong to that header.
- `aggregateSignatures` takes the header hash from the first verified operation,
  checks the others against it and returns `abi.encode(headerHash)`. It rejects
  an empty group.

Membership permits subsets of a batch. EntryPoint enforces nonce sequencing.
The aggregator compares the supplied and stored expiries. EntryPoint can enforce
the time bound only when the account returns it in `validationData`.
Public-mempool admission under [ERC-7562](https://eips.ethereum.org/EIPS/eip-7562)
and [ERC-7766](https://ercs.ethereum.org/ERCS/erc-7766) remains unqualified.

At depth 16 the signature body occupies **832 B** for two keys or **800 B** for
one. The analytical model counts the body only. The prefix adds its length
before ABI padding. For two keys, empty `initCode` and `paymasterAndData`, the
8,192 B operation limit leaves 6,912 B for `callData` with no prefix and
6,848 B with a 60-byte prefix. The bundle limit is 262,144 B.
See [public-mempool limits](post-quantum.md#creation-with-fingerprints-uses-the-native-path-only).
The header must be registered before a bundler includes an operation.

### Daily module integration

The [adapter test](../test/modules/Glaux7579AdapterAggregator.t.sol) uses
`Glaux7579Adapter` `1.1.0` with a 60-byte `validator || namespace || generation`
prefix. The adapter passes the body to `StarkDailyValidatorMock`, which reads
the nonzero `uint48` expiry and returns it with the aggregator address. The
adapter requires a live code pin from `setAggregator`. The test uses an
eight-slot account model and a mock verifier. A qualified validator must also
enforce the account's signing policy.

The `v0.9.0` [end-to-end suite](../test/modules/GlauxStarkDailyValidator.t.sol)
runs `GlauxStarkDailyValidator` through the adapter and `StarkBatchAggregator`
on the core account. It uses a mock proof verifier, so it exercises signer
enrollment, threshold and batch membership, never proof soundness.

The [DEEP-FRI integration test](../test/modules/Poseidon2DeepFriIntegration.t.sol)
pins the runtime code hash of the test-only `DeepFriVerifierMock` bridge that
wraps `Poseidon2DeepFriBatchVerifier`. It also pins the program ID and checks
the adapter’s 60-byte prefix. The tests reject direct batch registration with
raw experimental verifiers. A rejected proof leaves the batch empty. A valid
proof registers a two-operation header, then EntryPoint v0.7 executes both
operations through `handleAggregatedOps`. The three parameter sets use the same
header and separate proofs. This exercises the wiring only. The signature
constraints required by Section 7 remain open.

The standalone `GlauxPqDailyModule` accepts exactly `0x01` for aggregated
validation and takes its `uint40` expiry from the daily payload. Its
[EIP-712 daily digest](pq-daily-aggregation.md#2-daily-authorization-commitment)
differs from `opDigest` above. The module cannot consume the STARK envelope,
even with a zero-length prefix. The [daily tests](../test/modules/GlauxPqDailyModule.t.sol)
use a separate mock aggregator. Neither route changes the frozen core or
reserve rules.

The [standalone spending policies](pq-daily-aggregation.md#implemented-policies)
bind `gasHash = keccak256(abi.encode(accountGasLimits, preVerificationGas, gasFees))`
and `paymasterHash = keccak256(paymasterAndData)`.
Daily `maxPeriodFeeWei` uses fixed windows, so the boundary can admit 2× the
budget in quick succession. The policy vault uses a rolling fee ring and
an allowlisted transfer-only queue with `MIN_DELAY = 1 hour`. Both modules
accept successful ERC-20 calls to contracts with empty return data or one
ABI word equal to `1`.

The STARK hooks' lack of timestamp reads does not establish bundler compatibility
for other modules. Their fee caps can read `block.timestamp` during validation,
which conflicts with [ERC-7562](https://eips.ethereum.org/EIPS/eip-7562#opcode-rules)
`[OP-011]`. Trace the daily module's `EXTCODECOPY(RULES)` access with the
target bundler as well.

### `StarkBatchAggregatorV2` and the `v2` wire protocol

[`StarkBatchAggregatorV2`](../src/modules/StarkBatchAggregatorV2.sol) is a separate opt-in contract
that follows the `glaux.stark.op.v2` protocol of
[`glaux-eth/pq-stark-prover`](https://github.com/glaux-eth/pq-stark-prover) (`v0.5.1` wire protocol, preserved unchanged through `v2.0.0`).
`StarkBatchAggregator` keeps the `v1` protocol described above. The two protocols share the header
fields, `HEADER_TAG`, `SIG_TAG`, the signed `opDigest`, the Merkle node and padding rules, and the
per-operation signature encoding. They differ as follows.

| Item | `StarkBatchAggregator` | `StarkBatchAggregatorV2` |
|---|---|---|
| `HEADER_VERSION` | `1` | `2` |
| Operation tag | `keccak256("glaux.stark.op.v1")` | `OP_TAG_V2 = keccak256("glaux.stark.op.v2")` |
| Leaf fields after the tag | `userOpHash, sender, nonce, schemeId, signerCount, keySetHash` | `opDigest, schemeId, signerCount, keySetHash` |
| `publicInputsHash` | `keccak256(abi.encode(PROGRAM_ID, keccak256(abi.encode(header))))` | `keccak256(abi.encode(header))` |
| `MAX_BATCH_SIZE` | `65,536` (depth 16) | `128` (depth 7) |
| `SCHEME_ID` | Immutable, `1` or `3` | Constant `1` |
| `PROGRAM_ID` | Immutable, any nonzero value | Constant `keccak256("glaux.slh.sha2_128s.stark.v1.scheme1")` |
| Repeated `submitBatch` | Returns the stored header hash | Reverts with `BatchAlreadySubmitted` |

```text
opDigest = keccak256(abi.encode(SIG_TAG, userOpHash, keySetHash))
opLeaf   = keccak256(abi.encode(OP_TAG_V2, opDigest, uint8(1), signerCount, keySetHash))
```

`userOpHash` already binds the sender and the nonce. Neither contract accepts the other's headers or
leaves. The prover also limits a batch to 128 signer keys in total and rejects a repeated `userOpHash`,
so a batch in which every operation has two keys holds at most 64 operations. The contract cannot see
the key count and relies on the verifier for that limit.

At depth 7 the signature body occupies 544 B for two keys or 512 B for one.
`GlauxStarkDailyValidator` accepts a `StarkBatchAggregatorV2` deployed with `SIG_PREFIX_LENGTH = 60`,
because it reads the same `SIG_PREFIX_LENGTH()` and `SCHEME_ID()` views. The validator admits paths of
up to 16 elements. The aggregator rejects any path longer than 7 with `InvalidPathLength`.

The constructor takes the audited verifier code hash and `submitBatch` checks it again. The pin covers
the verifier's own code. The recursive verifier of `pq-stark-prover` also names two component
contracts, `WRAP()` and `REC()`. The deployer must compare their code hashes, and the verifier's own,
with the values published by the prover before deployment.

The [test suite](../test/modules/StarkBatchAggregatorV2.t.sol) uses a mock verifier that recomputes the
statement from the header and operation records. It exercises encoding parity, never proof soundness.
The SDK and the Python codec implement `v1` only. The qualification steps of
[Section 7](#7-qualification-before-activation) apply to this contract unchanged.

## 3. Post-quantum soundness rules

### Admissible proof systems

An aggregator proof counts as post-quantum authorization only if every cryptographic step is
transparent and hash-based.

1. **Commitments.** Each hash primitive must match the security property needed by its reduction, with
   no trusted setup and no structured reference string:
   - *Target / second-preimage primitives (Keccak-256 admissible at 128-bit attack complexity):* key
     bindings `keccak256(pk_i)`, `keySetHash`, `opDigest`, `opLeaf`, and Merkle authentication against
     committed witness signatures rely on target / second-preimage resistance (not generic collision
     finding on an attacker-chosen tree without a valid witness signature). Because generic quantum
     preimage/second-preimage search against a 256-bit hash succeeds with advantage `Theta(q^2 / 2^{256})`
     after `q` quantum queries, `q = 2^{128}` reaches `Omega(1)` success rather than negligible
     advantage (`128`-bit attack complexity corresponds to work `q / sqrt(eps) >= 2^{128}`, whereas
     concrete advantage `eps <= 2^{-128}` requires either `q <= O(2^{64})` quantum queries on 256-bit
     Keccak or a wider 512-bit hash).
   - *Collision-resistant STARK / recursive commitments:* a 256-bit digest provides at most ~85.3 bits of
     generic BHT quantum collision security (or ~103 bits under CNS depth-bounded parallel queries of
     sequential quantum depth `D <= 2^{50}` per `D * T^2 <= 2^{256}`). Any proof system or recursion
     layer whose soundness proof requires generic `128`-bit quantum **collision resistance** (rather than
     target/second-preimage or bounded-depth resistance) or negligible advantage above `q = 2^{64}` MUST
     instantiate a digest width of at least `384`–`512` bits (`SHA3-512` / `SHA-512`, or algebraic
     Poseidon2 parameterized for `>= 256`-bit quantum collision resistance), introducing a dedicated
     commitment profile under a later `HEADER_VERSION` than `2` (e.g. truncated `bytes32` EVM storage root paired with wide
     `bytes` STARK proof commitments or a 64-byte root extension) before qualification.
2. **Proximity testing.** FRI, circle FRI or WHIR. Fix the field, blowup factor, query count,
   grinding bits and folding schedule in `programId`.
3. **Fiat-Shamir.** A transcript over the same hash family that absorbs `publicInputsHash` first and every prover message before deriving each challenge.
4. **Composed soundness budget.** Distinguish **128-bit attack complexity** (minimum quantum
   work factor `>= 2^{128}` across every failure event) from **concrete advantage `eps_i(q_max)`** at an
   explicitly declared quantum query limit `q_max`. Before qualification, the qualification record
   MUST establish **both** requirements simultaneously:
   - minimum quantum attack complexity `min_i cost(eps_i = Omega(1)) >= 2^{128}` across every component
     under explicitly declared depth assumptions, **and**
   - a compatible query limit `q_max` and target advantage `eps_target(q_max)` bounded by the composed
     error allocation
     `eps_total(q_max) <= eps_sig(SLH-DSA) + eps_keybind + eps_merkle + eps_proximity + eps_fiat_shamir + eps_recursion <= eps_target(q_max)`,
     recording every conjecture alongside its provable bound.
5. **Recursion.** Recursion and proof compression must use the same class of system. The
   final on-chain proof is the transparent STARK itself.

### Prohibited backends

The following are **not admissible** as post-quantum authorization proofs, alone or as an
outer wrapper around a STARK.

| Excluded | Reason |
|---|---|
| Groth16, PLONK with KZG, any KZG polynomial commitment | Pairing-based and trusted setup. A discrete-logarithm break forges proofs. |
| BN254 (`alt_bn128` precompiles `0x06`–`0x08`) | Elliptic-curve pairings. Shor's algorithm breaks the underlying assumption. |
| BLS12-381 (EIP-2537 precompiles `0x0b`–`0x11`) | Same pairing assumption. |
| STARK-to-SNARK wrapping | The common gas optimization replaces the hash-based outer proof with a pairing-based one. |
| IPA or Bulletproofs over elliptic curves | Discrete-logarithm hardness. |
| EIP-4844 point evaluation (`0x0A`) as an authorization check | KZG over BLS12-381. Acceptable for data availability only. |

The aggregator must not accept any alternative verifier, selector or proof format. A replacement
verifier requires a new aggregator address, a new `programId` and new module authorization.

### Why contracts cannot read blob payloads

An EIP-4844 blob lives in the consensus layer as a sidecar. It never enters execution state
and no opcode returns its bytes. A contract sees only the versioned hash of each blob of the
current transaction through `BLOBHASH` (`0x49`) and the blob base fee through `BLOBBASEFEE`.
Consensus clients may prune sidecars after the 4,096-epoch retention window, about 18 days. The only on-chain link
from a versioned hash to content is the point evaluation precompile, a KZG opening check over
BLS12-381.

Consequently a blob can make batch data **available**, but a contract cannot check an
authorization witness stored there. Any binding from blob content to a hash-based root
inherits KZG assumptions. `BatchHeader.daCommitment` therefore records availability metadata
only. Authorization depends solely on the Keccak-256 `MerkleBatchRoot` and the STARK. A future
KZG break could let an attacker equivocate about archived bytes. It cannot forge an operation
that the aggregator accepts.

### Settlement architectures

| Architecture | Where operations execute | What the blob carries | Post-quantum boundary |
|---|---|---|---|
| **A. STARK proof in calldata, batch data in blob** | Ethereum L1 through EntryPoint v0.7 in chunked execution groups ([Section 4](#4-eip-7825-batch-splitting)) | Optional archive of the full batch preimage and witnesses so third parties can re-prove and audit | End to end, provided the archive stays availability-only |
| **B. ZK-rollup settlement** | The rollup, through the same aggregator deployed there | Rollup transaction data, including the proof and operations | End to end only if the rollup's own validity proof to L1 is also transparent and hash-based. A rollup that wraps into Groth16 or PLONK-KZG gives post-quantum authorization on L2 but classical settlement |
| **C. Ethereum native account abstraction** | Protocol validation frames under the draft [EIP-8141](https://eips.ethereum.org/EIPS/eip-8141) frame transactions, with draft scheme work such as EIP-8288 | Not required for authorization | Depends on the final EIPs. Adoption requires a scheduled fork, a final specification and client implementations |

Architectures A and B can be built on today's EVM. Architecture C keeps the same
`OpCommitment`, `MerkleBatchRoot` and `BatchHeader` ABI so a validation frame could verify the
same batch without EntryPoint. The [specification](spec/spec-part-02.md#61-reserve-at-creation)
already excludes draft EIP schemes from the reserve. That exclusion stands.

## 4. EIP-7825 batch splitting

[EIP-7825](https://eips.ethereum.org/EIPS/eip-7825) caps every transaction at
`16,777,216` gas (`2^24`). The native reserve already fits only `2 + 2k + q <= 16` SLH-DSA
verifications per transaction ([§4.3](spec/spec-part-01.md#43-continuous-integration-measurements)).
An aggregated batch is therefore split into **one proof verification transaction** followed by
**one or more execution groups**.

```text
tx 0          submitBatch(header, proof)                       -> records headerHash
tx 1 .. k     EntryPoint.handleAggregatedOps([{ops_j, aggregator, abi.encode(headerHash)}], beneficiary)
```

1. **Proof transaction.** It carries the header and the proof in calldata and executes the
   verifier. A proof cannot be split. If `21,000 + max(standard calldata + verifier gas,
   calldata floor)` exceeds the planning limit, the parameter set is not qualified for that
   network and the prover must shrink the proof by recursion.
2. **Execution groups.** Each group references the same `headerHash`. The bundler chooses the
   group capacity as `max_ops_per_tx` (largest `m` with `gas(m) <= floor(16,777,216 × (1 − headroom))`, where
   `gas(m)` is the larger of standard pricing and the EIP-7623 floor over the canonical ABI group calldata),
   or `min(max_ops_per_tx, max_ops_per_bundle)` when targeting the ERC-7562 public mempool (`262,144` B).
   Groups are balanced, so sizes differ by at most one.
3. **Ordering and expiry.** Independent operations using distinct `(sender, nonceKey)` sequences and
   non-conflicting state may land in any group order while `block.timestamp <= validUntil` (EntryPoint v0.7
   inclusive expiry boundary). Operations sharing a sequential `(sender, nonceKey)` or balance/policy
   dependencies must stay in ascending nonce order within the same group or execute strictly sequentially
   with sequential post-state simulation (`AA25` otherwise rejects out-of-order nonces). An operation
   that misses `block.timestamp <= validUntil` fails validation; since its EntryPoint nonce has not
   advanced, the witness can be included in a later batch without re-signing.
4. **Partial failure.** A reverted group affects only its own operations. The recorded root
   stays valid for the remaining groups. No group may combine operations from two headers.
5. **Simulation.** A bundler simulates each group against post-`tx 0` state (sequentially across
   groups whenever state dependencies exist) and applies ERC-7562 rules per group.

With the default 1-signer model parameters (`5%` headroom), canonical ABI framing yields an L1
execution group capacity of `156` operations at batch depth 9. A 500-operation batch therefore splits
into four groups of 125. Batches of up to 100 operations fit in one group, and 250 operations need two.

## 5. Analytical cost model

[`scripts/tools/pq_stark_batch_model.py`](../scripts/tools/pq_stark_batch_model.py) computes
canonical ABI calldata sizes, EIP-7825 chunking, ERC-7562 public-mempool admissibility, and per-user
USD cost for `N = 10, 50, 100, 250, 500` with SLH-DSA and leanSPHINCS witnesses (`--signers 1` or `2`).
Every output emits `schema_version: 2`, `source: "analytical-model"`, and rejects non-finite values
during serialization and report validation (`allow_nan=False`). Witness archives price the `BatchHeader`
plus per-operation 6-byte entry framing, serialized `PackedUserOperation` preimage, and 1- or 2-signer
keys and signatures (66 blobs for `N = 500`, 2-signer SLH-DSA). Tests live in
[`scripts/tools/test_pq_stark_batch_model.py`](../scripts/tools/test_pq_stark_batch_model.py).

```sh
python3 scripts/tools/pq_stark_batch_model.py --json-out stark-model.json --markdown-out stark-model.md
```

| Scenario | Settlement gas price | Calldata floor | Data availability |
|---|---|---|---|
| `l1-floor40` | L1 gas | 40 gas/B, [EIP-7623](https://eips.ethereum.org/EIPS/eip-7623) | Optional witness archive in blobs |
| `l1-floor64` | L1 gas | 64 gas/B, proposed [EIP-7976](https://eips.ethereum.org/EIPS/eip-7976), charged on every byte | Optional witness archive in blobs |
| `l2-blob1`, `l2-blob60`, `l2-blob100` | L2 gas | 40 gas/B on L2 execution | All L2 calldata posted in whole blobs at 1, 60 or 100 gwei |

- **Transaction gas.** `21,000 + max(4 × tokens + execution, floor)`, with
  `tokens = zero bytes + 4 × non-zero bytes`. Proof bytes, key IDs and Merkle paths are
  high-entropy. Each operation carries its payload plus the `userOp.signature` framing above.
  Under the 64 gas/B mode the proof transaction becomes floor-bound while it stays
  standard-bound at 40 gas/B.
- **Splitting.** Each row reports the proof transaction, the number and sizes of execution
  groups and the gas of each. The model rejects any parameter set where the proof transaction
  or a single operation exceeds the EIP-7825 planning limit.
- **Blobs.** `126,976` usable bytes and `131,072` blob gas per blob, at most six blobs per
  transaction. Blobs are bought whole for the batch, so small batches under blob stress pay for
  unused space. This shows how batch size amortizes blob cost.
- **Prover.** A fixed recursion cost plus a per-hash cost times the estimated hash calls per
  verification. SLH-DSA uses an estimated 2,200 SHA-256 compressions per signature. leanSPHINCS
  values are placeholders until its parameters freeze.

The outputs serve to compare designs and choose parameters. They are not measurements, price
forecasts or fee quotes. Measured evidence belongs in [evidence](evidence.md) under its own
provenance label.

## 6. Witness schemes and adoption gates

### Frozen reserve

FIPS 205 Pure SLH-DSA-SHA2-128s with an empty context remains the **only** reserve scheme
([§6.1](spec/spec-part-02.md#61-reserve-at-creation)). The reserve vector, `MIGRA`, certificates
and built-in `pqSpend` keep their native verification path. The aggregator never authorizes
a reserve operation. `schemeId = 0x01` lets daily keys use the same standardized scheme inside
the STARK.

### Experimental daily scheme

`schemeId = 0x03` selects P2SPX-C-GL8-128s from
[`glaux-eth/pq-stark-prover`](https://github.com/glaux-eth/pq-stark-prover).
The [aggregator tests](../test/modules/StarkBatchAggregatorProd.t.sol) check the
`V1` `n1_single_op` public input hash. This vector checks encoding parity only.
The [daily validator tests](../test/modules/GlauxStarkDailyValidator.t.sol) use a mock
proof verifier for both schemes. The experimental scheme remains unqualified for real funds.

### leanSPHINCS qualification gates

[`leanSPHINCS`](https://github.com/ethereum/lean-sphincs) is a stateless SPHINCS-family
hash-based signature developed for proof-friendly verification. It is a candidate **daily
companion** next to the frozen reserve. `schemeId = 0x02` stays reserved and rejected until
every gate below passes for one exact parameter set.

| Gate | Pass condition |
|---|---|
| Parameter freeze | One published, versioned parameter set with hash function, tree heights, Winternitz or FORS settings and encodings, fixed in `programId` and the module policy |
| Audit completion | Independent audits of the specification, the reference signer and verifier and the in-circuit verifier, with every finding resolved or explicitly accepted |
| Multi-user and QROM proof | A published security proof covering multi-user, multi-target attacks and the quantum random oracle model at the claimed level for the declared signing budget |
| Mobile signer benchmark | Reproducible key generation and signing time, memory and battery figures on current iOS and Android devices with hardware-backed key sealing |
| Test vectors | Deterministic known-answer vectors and a second independent implementation that agrees on them |

Until then leanSPHINCS appears only in the analytical model, with provisional sizes. Passing
the gates admits it as a daily witness scheme. It does not make it a reserve scheme.

### Watchlist for the NIST additional signature process

SQIsign (isogenies) and MAYO (multivariate, parameter set `MAYO-2`) offer small signatures.
MAYO-2 has a public key of about 5 KB and a signature under 200 B. SQIsign at level I has a
public key under 100 B and a signature of about 150 B. Their hardness assumptions are not
hash-based and are newer than those of SLH-DSA. Both stay on a watchlist and can be considered
as witness schemes only if all of the following hold.

1. The scheme advances through the third round of the NIST additional digital signature
   process to a final standard with fixed parameters.
2. No published attack lowers the claimed security level for the selected parameter set.
3. Constant-time signer implementations exist, with known-answer vectors.
4. The in-circuit verification cost is measured and the prover still meets the batch latency target.
5. Hardware or mobile signers support the scheme.

A watchlist scheme never becomes a reserve scheme through this specification.

## 7. Qualification before activation

1. Differential-test leaf, root and header encodings across the prover, the aggregator and an
   independent decoder against the deterministic golden vectors below, including padding, `leafIndex`
   bounds and path length.
2. Test forged proofs, wrong `programId`, header replay across chains and aggregators, expired
   roots, mixed-header bundles, duplicate operations and reordered groups.
3. Measure `submitBatch` and each group size on every target fork, with the result labelled
   `local-measured` or `live-probe` in the evidence record, separate from model output.
4. Run bundler admission against the [PQ-AA matrix](pq-aa-matrix.md) for aggregated operations.
5. Demonstrate native two-key recovery with the prover and aggregator offline.
6. Publish the verifier bytecode, `programId`, soundness parameters and an independent audit
   before any module points at the aggregator.

### Deterministic commitment golden vectors

Inputs: `version = 1`, `chainId = 1`, `pk0 = 0x11 * 32`, `pk1 = 0x22 * 32`,
`userOpHash = 0xaa * 32`, `sender = 0x1000000000000000000000000000000000000001`, `nonce = 7`,
`schemeId = 1`, `signerCount = 2`, `entryPoint = 0x0000000071727De22E5E9d8BAf0edAc6f37da032`,
`aggregator = 0x2000000000000000000000000000000000000002`, `batchSeq = 1`, `prevHeaderHash = 0`,
`opCount = 1` (singleton tree: `depth = 0`, so `merkleBatchRoot = leafNode(0)` directly;
`inner(leafNode(0), bytes32(0))` is listed separately below as the padded-sibling inner-node primitive),
`validUntil = 1800000000`, `programId = 0xbb * 32`, `daCommitment = 0`.

| Vector | Value |
|---|---|
| `OP_TAG` | `0x04ec13d38610de185d93c0cfbd7703ab6a4b33d4c0880dc57dd0bf893c74d556` |
| `HEADER_TAG` | `0xf27cef9d1f288cfb44b1a880e1436a431dbeaa6496184b69d097fac8ce027244` |
| `SIG_TAG` | `0x5c4a29bde8a8773b7fc28ec23016a7228d456ae6874d6258a3f6625b23cbbcd1` |
| `keyId(pk0)` | `0xb569321de72d0af89c2fb48a484de3fc9343f31600ae1f3e13d633cb48cbf816` |
| `keyId(pk1)` | `0xc4bd59e1394781d1c7bf20a2c0b30c2acc9fbdd52dc5e0d76917de4034ebdf59` |
| `keySetHash` | `0x8c0b79a1edacbef7a2b7192b469e2ce0291a8e1ed64edd247a9d562c7f878ea5` |
| `opDigest` | `0x0d181974b103203cd63366ac72469c87addf32f82a5bc45eb136cfd71cedb69a` |
| `opLeaf` | `0x138e9bf64ab59b1f0d4d55a9f0cd102c2735b598b52a98e8f52e78fc72267970` |
| `leafNode(0)` (`0x00 \|\| opLeaf`) | `0x6bd9db1064af993415473d805c33368c82c543b4a8bf19a103159fbeac535591` |
| `inner(leafNode(0), 0x00..00)` (padded inner primitive) | `0x5e27d689a5c6593cf22203967b518d86fc59d2f2d2c77acdc29398896f6b5652` |
| `headerHash` (`opCount = 1`, `root = leafNode(0)`) | `0x94ef47d81c3d07dff36c36f01abad3f00106b1318b6ed693ab498cd6fb8c8954` |

## References

- [ERC-4337](https://eips.ethereum.org/EIPS/eip-4337) and the EntryPoint v0.7 `IAggregator` interface
- [ERC-7562](https://eips.ethereum.org/EIPS/eip-7562) validation rules
- [EIP-4844](https://eips.ethereum.org/EIPS/eip-4844) blob transactions
- [EIP-7623](https://eips.ethereum.org/EIPS/eip-7623) and [EIP-7976](https://eips.ethereum.org/EIPS/eip-7976) calldata floors
- [EIP-7825](https://eips.ethereum.org/EIPS/eip-7825) transaction gas limit cap
- [EIP-8141](https://eips.ethereum.org/EIPS/eip-8141) frame transactions (draft)
- [FIPS 205](https://csrc.nist.gov/pubs/fips/205/final) SLH-DSA
- [NIST additional digital signature schemes](https://csrc.nist.gov/projects/pqc-dig-sig)
- [`ethereum/lean-sphincs`](https://github.com/ethereum/lean-sphincs)
- Related: [post-quantum design](post-quantum.md), [L1→L2 keystore proofs](l1-l2-keystore-proofs.md#9-measurements-and-qualification), [threat model](threat-model.md), [milestones](milestones.md)
