# Transparent STARK aggregator for post-quantum daily authorization

> **Status.** glaux is an unaudited reference implementation. Release `v0.8.0` (2026-12-13) is an unbroadcast candidate for the local test bench only, keeping the core contracts, their `codehash.lock` entries, and `deploy/glaux-k1-testnet-candidate.json` frozen at the `v0.6.0` (`d7dfcb46`) unaudited baseline (`canonical: false`, `chains: {}`), with the opt-in `src/modules/` suite expanded and locked with `canonical: false`. Do not use the candidate to hold real funds.

**Engineering specification, implemented in `v0.8.0`.** The core baseline is `v0.6.0` (`d7dfcb46`).
`StarkBatchAggregator` is implemented in
[`src/modules/StarkBatchAggregator.sol`](../src/modules/StarkBatchAggregator.sol) and the daily
module in [`src/modules/GlauxPqDailyModule.sol`](../src/modules/GlauxPqDailyModule.sol). Both are
opt-in, OFF by default, unaudited and locked in `codehash.lock` with `canonical: false`. The core
contracts are unchanged. No transparent STARK verifier, proof program or parameter set is qualified,
and no network is qualified for this protocol. Every cost figure in this document is an
`analytical-model` estimate.

### Contract constants

| Constant | Value | Meaning |
|---|---|---|
| `HEADER_VERSION` | `1` | Required `BatchHeader.version` |
| `MAX_BATCH_SIZE` | `1 << 16` (`65,536`) | Largest `opCount`, so the Merkle depth is at most 16 |
| `MAX_BATCH_TTL` | `7 days` | Upper bound of the registration window for `validUntil` |
| `SCHEME_ID` | `1` | Pure SLH-DSA-SHA2-128s. `0x02` stays reserved for leanSPHINCS and every other value is rejected |
| `SIG_PREFIX_LENGTH` | `uint16` immutable set at deployment | Length in bytes of the opaque leading prefix before the canonical per-operation signature body |

[`src/modules/StarkBatchAggregator.sol`](../src/modules/StarkBatchAggregator.sol) is authoritative
for every constant above.

## 1. Scope and status

Two SLH-DSA-SHA2-128s signatures cost 15,778 B of proof data and roughly 0.8 M gas each
to verify on chain ([reference corpus](pq-aa-matrix.md#scenarios-and-public-mempool-limits)).
That suits rare reserve operations. It does not suit everyday spending. This specification
moves signature verification off chain into a transparent, hash-based STARK and leaves one
proof verification per batch on chain. Each user operation then carries only a Merkle path.

The design has three parts.

1. An off-chain prover checks every witness signature and proves the batch with a
   transparent hash-based proof system, for example FRI-based Plonky3, circle-STARK Stwo,
   WHIR or leanVM.
2. A permissionless `StarkBatchAggregator` verifies the proof once and records the batch root.
   It implements the ERC-4337 EntryPoint v0.7 `IAggregator` interface.
3. A daily post-quantum module on each account, `GlauxPqDailyModule`, accepts the aggregator
   for authorized keys. Accounts that route daily validators through `Glaux7579Adapter` `1.1.0`
   authorize the aggregator with `setAggregator` instead.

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
    uint8   schemeId;    // 0x01 = SLH-DSA-SHA2-128s; 0x02 reserved for leanSPHINCS after its gates pass
    uint8   signerCount; // 1 or 2, fixed by the daily module policy
    bytes32 keySetHash;  // keccak256(abi.encode(bytes32[] keyIds)) in ascending signer order
}

opLeaf = keccak256(abi.encode(OP_TAG, userOpHash, sender, nonce, schemeId, signerCount, keySetHash))
```

Each signer key `i` signs the 32-byte digest `opDigest = keccak256(abi.encode(SIG_TAG, userOpHash, keySetHash))`.
For SLH-DSA use Pure SLH-DSA-SHA2-128s with an empty context, as for the reserve
([signature format](post-quantum.md#signature-scheme-and-fixed-format)). The circuit must
enforce all of the following for every leaf.

- `keccak256(pk_i) == keyIds[i]` for each signer, with distinct, strictly ascending `keyIds`.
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

Leaves are never sorted. The leaf index fixes the left or right position at each level.
A verifier must reject `leafIndex >= opCount` and paths whose length differs from `depth`.

### Batch header and public inputs

```solidity
struct BatchHeader {
    uint32  version;          // HEADER_VERSION = 1
    uint64  chainId;          // must equal block.chainid
    address entryPoint;       // pinned EntryPoint v0.7
    address aggregator;       // address(this) of the verifying aggregator
    uint64  batchSeq;         // lastSeq + 1
    bytes32 prevHeaderHash;   // header hash recorded for lastSeq, zero for the first batch
    uint32  opCount;
    bytes32 merkleBatchRoot;
    uint48  validUntil;       // registered when block.timestamp < validUntil <= block.timestamp + MAX_BATCH_TTL; valid through block.timestamp <= validUntil
    bytes32 programId;        // hash of the pinned AIR or guest program, field, hash and FRI/WHIR parameters
    bytes32 daCommitment;     // availability metadata only (Section 3), zero if no archive is posted
}

headerHash   = keccak256(abi.encode(HEADER_TAG, header))
publicValues = abi.encode(header)   // exactly 352 bytes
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
does not recompute. The exact preimage of `publicInputsHash` is `abi.encode(PROGRAM_ID, keccak256(abi.encode(header)))`, defined in [`src/modules/StarkBatchAggregator.sol`](../src/modules/StarkBatchAggregator.sol).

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
    // Proof verification transaction. Permissionless.
    function submitBatch(BatchHeader calldata header, bytes calldata proof) external;

    // IAggregator (EntryPoint v0.7)
    function validateSignatures(PackedUserOperation[] calldata userOps, bytes calldata signature) external view;
    function validateUserOpSignature(PackedUserOperation calldata userOp) external view returns (bytes memory);
    function aggregateSignatures(PackedUserOperation[] calldata userOps) external view returns (bytes memory);

    // Deterministic helpers shared with provers and clients
    function publicInputsHash(BatchHeader calldata header) external view returns (bytes32);
    function userOpHash(PackedUserOperation calldata userOp) external view returns (bytes32);
}

// userOp.signature: fixed prefix, then the canonical body
prefix (SIG_PREFIX_LENGTH bytes) ||
abi.encode(bytes32 headerHash, uint32 leafIndex, uint8 schemeId, uint48 validUntil, bytes32[] keyIds, bytes32[] path)
// UserOpsPerAggregator.signature
abi.encode(bytes32 headerHash)
```

`userOp.signature` is an envelope. The first `SIG_PREFIX_LENGTH` bytes form an opaque fixed prefix skipped during decoding (for example a validity/routing header), and the canonical 6-field body starts exactly at offset `SIG_PREFIX_LENGTH`. Every decoding rule below applies to that body, with `SIG_PREFIX_LENGTH` configured as an immutable `uint16` in [`src/modules/StarkBatchAggregator.sol`](../src/modules/StarkBatchAggregator.sol). The Python codec
[`scripts/tools/pq_stark_batch_codec.py`](../scripts/tools/pq_stark_batch_codec.py) encodes and decodes
the body only. `userOpHash(userOp)` recomputes the EntryPoint v0.7 hash locally from the pinned
`entryPoint` and `block.chainid`.

`submitBatch` is an ordinary transaction outside ERC-4337 validation. It must check `version`
(`HEADER_VERSION`), `chainId`, `entryPoint`, `aggregator`, `programId`, `batchSeq`, `prevHeaderHash`,
`1 <= opCount <= MAX_BATCH_SIZE` and the `validUntil` registration window
(`block.timestamp < validUntil <= block.timestamp + MAX_BATCH_TTL`), then require
`IStarkBatchVerifier.verifyProof(publicInputsHash(header), proof)` to succeed. On success it stores `(merkleBatchRoot, opCount, validUntil)` under
`headerHash` and emits the full header. A failed proof writes nothing.

Both `validateUserOpSignature` and `validateSignatures` execute the exact same shared per-operation
verification procedure `_verifyPerOp(userOp, expectedHeaderHash)` without reading `TIMESTAMP`:

1. Skip the `SIG_PREFIX_LENGTH`-byte prefix of `userOp.signature`, then decode the body canonically
   (rejecting non-canonical offsets/lengths or trailing bytes) as
   `abi.encode(headerHash, leafIndex, schemeId, validUntil, keyIds, path)` with `schemeId == SCHEME_ID`. When called from
   `validateSignatures`, require `headerHash == expectedHeaderHash`.
2. Load the stored `BatchRecord` for `headerHash`; require `opCount != 0`, `storedValidUntil != 0`,
   and **`validUntil == storedValidUntil`**. Expiry is never checked against `TIMESTAMP` inside
   validation; EntryPoint and bundler simulation enforce `block.timestamp <= validUntil`.
3. Require `leafIndex < opCount`, `path.length == ceil(log2(opCount))` (with `depth = 0` when
   `opCount == 1`), and strictly ascending distinct `keyIds` matching `signerCount` (`1` or `2`).
4. Recompute `userOpHash(userOp)` locally using the EntryPoint v0.7 formula from the pinned `entryPoint`
   and `block.chainid`, reconstruct `keySetHash` and `opLeaf`, and verify the binary Merkle `path` at
   `leafIndex` against the stored `merkleBatchRoot`. Revert on any mismatch.

`validateUserOpSignature(userOp)` runs `_verifyPerOp(userOp, headerHash)` and returns the canonical
re-encoded replacement signature `abi.encode(headerHash, leafIndex, schemeId, validUntil, keyIds, path)`
with header, keys, expiry, and Merkle path intact. `validateSignatures(userOps, signature)` decodes
`headerHash = abi.decode(signature, (bytes32))` and verifies every operation in `userOps` with
`_verifyPerOp(userOps[i], headerHash)`. `aggregateSignatures` verifies all operations reference the
same registered `headerHash` and returns `abi.encode(headerHash)`. Replay protection is the EntryPoint
nonce, which `opLeaf` binds.

[ERC-7562](https://eips.ethereum.org/EIPS/eip-7562) and [ERC-7766](https://ercs.ethereum.org/ERCS/erc-7766)
shape four constraints for public-mempool admission.

- Validation code must not read `TIMESTAMP`. The batch expiry therefore travels in
  `userOp.signature`, the aggregator enforces exact equality with `storedValidUntil`, the daily module
  returns it as `validUntil` in `validationData`, and EntryPoint plus bundler simulation enforce
  `block.timestamp <= validUntil`.
- Validation code must not call EntryPoint view functions, so `userOpHash` is recomputed locally.
- The aggregator must be staked. Validation reads only the aggregator's own storage and the sender's storage.
- Individual validation (`validateUserOpSignature` -> `account.validateUserOp` with the replacement
  signature) and aggregated execution (`handleAggregatedOps` -> `account.validateUserOp` with the
  identical replacement signature) both decode the same 6-field signature and produce the exact same
  `validationData` return value per ERC-7766.

A per-operation signature body at depth 16 with canonical ABI framing is **832 B** for two keys
(**800 B** for one key). The deployed envelope adds `SIG_PREFIX_LENGTH` bytes to each figure, and the
analytical model below counts the body only. The body leaves at least `7,360 B` within ERC-7562's `MAX_USEROP_SIZE` (`8,192 B`)
for the remainder of `PackedUserOperation`; public-mempool admission independently requires the full
ABI-encoded `PackedUserOperation` to be `<= 8,192 B` (meaning `callData <= 6,912 B` when
`initCode` and `paymasterAndData` are empty at depth 16 with 2 keys, or `8,224 B > 8,192 B` at
`callData = 6,913 B`, both computed for the body without the prefix, so the deployed prefix lowers the
`callData` bound accordingly) and each group's bundle calldata `<= MAX_BUNDLE_SIZE` (`262,144 B`). The model's
`public_mempool_admissible` field tracks full operation and bundle size eligibility. A native SLH-DSA
pair cannot fit `MAX_USEROP_SIZE`
([public-mempool limits](post-quantum.md#creation-with-fingerprints-uses-the-native-path-only)), and a
bundler can include an operation only after `submitBatch` for its header has landed.

### Daily module integration

In `MODE_PQ` the account delegates `validateUserOp` to an admissible module
([optional post-quantum module](post-quantum.md#optional-post-quantum-module)). Both during
individual validation and during repeated validation under `handleAggregatedOps` with the replacement
signature returned by `validateUserOpSignature`, `GlauxPqDailyModule` decodes the canonical 6-field
body after the `SIG_PREFIX_LENGTH` prefix, enforces `schemeId`, `keyIds`, policy caps, and positive
`validUntil`, and returns identical `validationData = packValidationData(aggregator, validUntil, 0)`
(with the pinned aggregator address in the low 160 bits and `validUntil` in bits `[160..207]`). An
aggregated envelope never validates without the pinned aggregator. The separate direct path, which
carries the original signatures, returns a zero authorizer
([daily authorization](pq-daily-aggregation.md#direct-path)). On the ERC-7579 route,
`Glaux7579Adapter` `1.1.0` accepts the aggregator result only for an aggregator authorized with
`setAggregator`. Installing, replacing or removing the module uses the existing two-key `SEL_PQ_MODULE` path under
[§6.5](spec/spec-part-02.md#65-spending-after-migra). The module and aggregator need their
own qualification. Neither changes core code or reserve rules.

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
     `HEADER_VERSION = 2` commitment profile (e.g. truncated `bytes32` EVM storage root paired with wide
     `bytes` STARK proof commitments or a 64-byte root extension) before qualification.
2. **Proximity testing.** FRI, circle FRI or WHIR. Fix the field, blowup factor, query count,
   grinding bits and folding schedule in `programId`.
3. **Fiat-Shamir.** A transcript over the same hash family that absorbs `programId` and the
   public values first and every prover message before deriving each challenge.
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
