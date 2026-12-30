# TypeScript SDK

This page is the technical reference for `@glaux-eth/sdk`, the TypeScript client library in [sdk/](../sdk/README.md). It covers the public interface exported from `sdk/src/index.ts`, the embedded testnet candidate manifest, the runnable multi-network example, and the CI job that guards the package. For the operational rules every wallet must follow, read [client guidance](client-guidance.md) first. This page describes the tools, and that page defines how to use them safely.

## Package

The MIT-licensed `@glaux-eth/sdk` package in this checkout is version `0.15.0`. The SDK exposes deployment manifests for the live `v0.6.0` (`k1`) core and the local `v0.15.0` (`k2`) candidate through `TESTNET_CANDIDATE_MANIFESTS`. It supports the opt-in `src/modules/` suite, including `@glaux-eth/sdk/viem`, `FileEip5792Store`, `FileCapsuleStore`, EIP-8141 helpers, `coaLint`, `coaGate`, `stagioni`, `capabilityFragments`, `defiSession`, `pqSeed`, `webauthnPqcCose`, `ensipPqDiscovery`, log-free recovery capsules, and the offline `pq-recovery` CLI. The [specification](spec/README.md) defines the core wire formats.

The initial npm package `@glaux-eth/sdk` `0.1.0-alpha.0` shipped with repository release `v0.4.0`. On npm, the `latest` and `alpha` tags point to `0.12.0`, first published under `alpha` on 2026-12-21 and promoted to `latest` on 2026-12-22. Install it with `npm install @glaux-eth/sdk` or pin it with `npm install @glaux-eth/sdk@0.12.0`. Publication of `0.15.0` to npm remains pending. Run the following commands from a checkout of the `v0.15.0` release to build the SDK from source.

```bash
npm --prefix sdk ci --ignore-scripts
npm --prefix sdk run build
```

| Property | Value |
| --- | --- |
| Name and version | `@glaux-eth/sdk` `0.15.0` (MIT) |
| Runtime | Node.js 20 or later, or any modern bundler. ESM (`dist/esm`), CommonJS (`dist/cjs`), and declarations (`dist/types`). `sideEffects: false`. |
| Runtime dependencies | `@noble/hashes` and `@noble/curves` only |
| Compiler settings | `strict`, `noUncheckedIndexedAccess`, `exactOptionalPropertyTypes`, `verbatimModuleSyntax`, target ES2022, `NodeNext` modules |

Byte values cross the interface as lowercase `0x` hex text (`Hex`, `Hex32`, `Address`) or as `Uint8Array` (`BytesLike`). Integers are `number` or `bigint` (`UintLike`). Every decoded value comes back in canonical lowercase hex. Inputs given as buffers are copied before any asynchronous step, so a caller that mutates its buffer later cannot change what was checked or signed.

### Errors

Use `isGlauxErrorLike(error)` to recognize the following `GlauxError` subclasses by their stable string `code` across ESM and CommonJS builds.

| Class | `code` | Raised for |
| --- | --- | --- |
| `CodecError` | `CODEC` | Malformed bytes, wrong lengths, unknown fields, non-canonical encodings |
| `CommitmentError` | `COMMITMENT` | A birth, opening, or address that does not match its commitment or that the account would refuse |
| `SignerError` | `SIGNER` | A signer that does not hold the key of its seat, a zero expiry, or a refused signing request |
| `EquivocationError` | `EQUIVOCATION` | A journal position that already holds a different payload |
| `NonCanonicalManifestError` | `NON_CANONICAL_MANIFEST` | A manifest with `canonical: false` loaded without `allowNonCanonical: true` |
| `Eip5792Error` / `Eip5792RpcError` | `EIP5792` | A refused EIP-5792 request. `rpcCode` carries the JSON-RPC error code. |
| `StaleCapsuleError` | `STALE_CAPSULE` | A recovery capsule that is stale against the chain or repeats or predates the accepted lineage head. [Recovery capsules](#recovery-capsules) |

`verifyAddressClaim` has a separate `AddressVerificationError` class extending `Error`. Its string `code` identifies the finding. An `exitCode` of `1` indicates a verification finding such as `ACCOUNT_MISMATCH`, and `2` indicates an input problem such as `BAD_INPUT` or `NONCANONICAL_MANIFEST`. Use `isAddressVerificationErrorLike(error)` when catching errors across builds. It checks the error name, string code and exit code because each build defines its own class.

Three other modules throw errors outside `GlauxError`, which `isGlauxErrorLike` does not recognize:

- [`webauthnPqcCose`](#webauthn-credential-codecs-webauthnpqccose) throws `CborError` and `WebAuthnError`. Both extend `Error` and carry no `code`.
- [`ensipPqDiscovery`](#ensip-5-post-quantum-discovery-ensippqdiscovery) throws `EnsipPqDiscoveryError`, which extends `Error` and has a stable `code` and a `detail` (the message without its code prefix). Its subclasses are `EnsipPqGuardianTopologyLeakError`, `EnsipPqEnvelopeAuthError` and `EnsipPqOnChainMismatchError`. Compare `code`: the runtime `name` of these classes has no `EnsipPq` prefix (for example `DiscoveryError`).
- [`pqSeed`](#deterministic-pq-seeds-pqseed) uses `TypeError` and `RangeError` for input validation.

For signature checks, `verifyErc1271Onchain` and `verifyErc6492Offchain` return a result with `valid` and an optional `reason`, while signature predicates (`verifyCurveSig`, `verifyPqSig`, `verifyPqPair`, and the per-kind `verify*` functions) return `false`.

## Built-in client safeguards

These checks run in the client. The wallet chooses when to call them and supplies the trusted inputs.

### Before accepting an account or module

**Check a recovery record before using it.** [`parseRecoveryDescriptor`](../sdk/src/recovery/descriptor.ts) scans the text without `JSON.parse`, rejects duplicate fields and preserves large integers exactly. Follow it with [`validateRecoveryDescriptor`](#recovery) to replay the signed history. [`loadDeploymentManifest`](../sdk/src/deployments.ts) independently derives all six `CREATE2` addresses and compares all four code-hash pins with the corresponding runtime hashes in the manifest. Authenticate the manifest and check deployed code separately. [Deployment manifests](#deployment-manifests)

**Inspect the code you are about to authorize.** [`checkModuleCode`](../sdk/src/commitment.ts) disassembles EVM bytecode, skipping `PUSH` data, and returns the hash of the full runtime. It rejects empty code, the entire `0xef01` delegation prefix, EOF magic `0xef00`, `SELFDESTRUCT`, `CALLCODE` and, by default, `DELEGATECALL`.

To allow a pinned `DELEGATECALL`, set `allowPinnedDelegatecall: true` and supply `pinnedDelegatecallTargets`. The scanner tracks an allowlisted `PUSH20` literal through up to eight stack operations, including `DUP`, `SWAP` and `POP`. The target must still occupy the second stack slot at the call, just below the gas argument. Loads and control flow discard the pin. Supply both `deployedAtBlock` and `currentBlock` to enforce `currentBlock > deployedAtBlock` for EIP-6780. Omitting both skips the deployment check.

### Before signing

**Find passkeys that could fail together.** [`auditPasskeyRpIds`](../sdk/src/guards/rpId.ts) groups slots sharing a relying-party ID hash. Use the [passkey audit](#passkey-relying-party-audit) to spot two credentials that depend on the same domain.

**Test a reserve key without authorizing a spend.** Generate a fresh 32-byte challenge with `createPqHealthcheckChallenge()`, call [`signPqHealthcheck`](../sdk/src/signers/pqCustody.ts) and check `verifyPqHealthcheck` against the expected public key. The [signer](../sdk/src/signers/slhDsa.ts) uses the FIPS 205 context `glaux.healthcheck.v1`. The [on-chain verifier path](../src/GlauxChecks.sol) uses an empty context, so it rejects the health-check signature even for the same digest. The check counts toward the [signing budget](#slh-dsa-sha2-128s) and consumes no journal position.

**Detect address poisoning before sending funds.** [`checkAddressPoisoning`](../sdk/src/preflightGuards.ts) compares the first and last four hex digits by default against supplied references. Pass `expected` for an exact match. `checkSafeDestination` rejects L1-to-L2 aliases of zero and known L1 contracts using offset `0x1111000000000000000000000000000000001111`. With `destinationCode`, it refuses EIP-7702 (`0xef0100`) by default and requires separate verification for draft EIP-7851 (`0xef0101`). Use `verifyEip7702DelegatePin` to check an intended delegate.

**Check what the signature will authorize.** On an independent device, [`verifyClearSigningIntent`](../sdk/src/intent/verifier.ts) decodes calldata and rebuilds the digest from trusted context. Its ten risk classes cover unlimited, nonzero, operator and Permit2 approvals, blind calldata, self-calls, deferred configuration changes, PQ migration, PQ module changes and core upgrades. [Clear-signing inputs and results](#independent-clear-signing)

**Prevent conflicting changes across chains.** [`guardBeforeSign`](../sdk/src/journal.ts) reserves the account’s update nonce or other authorization position before invoking the signer. Conflicting payloads raise `EquivocationError`. On one host, the [Node file store](../sdk/src/node/fileJournal.ts) uses an exclusive lock, file `fsync`, atomic rename and directory `fsync`. All signers must share the same journal. [Retries and upgrade renewals](#anti-equivocation-journal)

### Receiving and verifying results

**Catch malformed hybrid stealth keys before publishing them.** [`stealth.ts`](../sdk/src/stealth.ts) checks that each ML-KEM-768 public-key coefficient is below 3,329 when parsing or registering an ERC-8441 Scheme 3 meta-address through ERC-6538. For ERC-5564 announcements it checks the compressed secp256k1 point, the 1,088-byte ciphertext length for Scheme 3 and the presence of a view tag.

**Distinguish native ETH from token transfers after a sweep.** [`checkPostSweepState`](../sdk/src/preflightGuards.ts) recognizes EIP-7708 native transfers by system emitter and event layout, requiring three topics and one value word. It checks outgoing ETH against the intended recipient and allowed sinks, keeping those logs out of token accounting.

**Check which changes survived a batch rollback.** For draft EIP-8141 frame transactions, [`verifyEip8141FrameReceipt`](../sdk/src/eip8141.ts) checks the receipt and groups persisted, rolled-back, failed and skipped frames. Supply `expectedFrameCount` to catch missing trailing frames. Require `persistedCount === frameCount` when every frame must take effect.

**Verify an L1 checkpoint before importing it on L2.** [`verifyMptProof` and `verifyL1KeystoreProof`](../sdk/src/l1L2Keystore.ts) verify Merkle Patricia trie inclusion in TypeScript. The latter checks the anchor account and its checkpoint storage against a supplied L1 state root. Authenticate that root independently and wait for [destination L2 finality](l1-l2-keystore-proofs.md#5-what-proves-ethereum-finality) after import.

The [main SDK exports](../sdk/src/index.ts) have just two [runtime dependencies](../sdk/package.json), `@noble/curves` and `@noble/hashes`. Import the filesystem adapter separately from `@glaux-eth/sdk/node`.

## Deployment manifests

A manifest is a JSON document of schema `create2-dag-manifest/1` (`DEPLOYMENT_MANIFEST_SCHEMA`) that lists the six contracts of one deployment, created in order by the deterministic deployment proxy `NICK`:

| Role | Contract | v0.6.0 (k1) live address | v0.15.0 (k2) candidate address |
| --- | --- | --- | --- |
| `F` | `P256Verifier` | `0xA8Aa7d6525aB427D1A4a51cE2a4b2ad7D97d6EF3` | `0xA8Aa7d6525aB427D1A4a51cE2a4b2ad7D97d6EF3` |
| `V` | `GlauxSlhVerifier` | `0x8E54Ce06A80620061bf0c54251F5F888b800CAf9` | `0x8E54Ce06A80620061bf0c54251F5F888b800CAf9` |
| `C` | `GlauxChecks` | `0xD09dfd9DAEF8A1c6b89b54c759351913917D3a2d` | `0xD09dfd9DAEF8A1c6b89b54c759351913917D3a2d` |
| `R` | `GlauxCold` | `0x3b7A0Ba150d21F5081Ad382E325D26a9536882da` | `0x751d12235d348543E8e1E565653D6A9Af6487909` |
| `I` | `GlauxAccount` | `0x91cc8B13A3860F6b35DDb2E6860825E833b0dC06` | `0x1F69833dbcf9B90e6aeE54c9a4544b5ec10F5e1d` |
| `Entry` | `GlauxEntry` | `0x1338667649bBfb818ee6d9F938CF34C3f722b79f` | `0x67c2fEEBa3FcB8754A837dD12aDd4F33497c886D` |

`loadDeploymentManifest(raw, options)` accepts JSON text or a parsed value. Alongside the [address and code-hash checks](#before-accepting-an-account-or-module), it checks constructor arguments against earlier nodes, every per-network `init_hash` against `initHash(addresses.I)` and any creation calldata supplied. The `chains` member is optional: a manifest without it, or with an empty object, records no deployed network. `nick_dag.salt_scheme` is optional and kept only when present. Addresses are accepted in lowercase or valid EIP-55 form and returned in lowercase. The result is deeply frozen.

The two outcomes have distinct static types. A call without options returns `CanonicalDeploymentManifest` and throws `NonCanonicalManifestError` for a test deployment. A call with `{ allowNonCanonical: true }` returns `DeploymentManifest`, whose `canonical` member must be checked before its addresses are treated as canonical.

The [v0.6.0 deployment manifest](../deploy/glaux-k1-testnet-candidate.json) is pre-canonical. Its `chains` map records the [four live Tier 1 testnets](multichain.md#live-tier-1-testnets-v060-pre-canonical-candidate-canonical-false). Load it explicitly with `loadDeploymentManifest(raw, { allowNonCanonical: true })`. Its pins are `CHECKS_HASH = 0xb08ebf8c79fb1ce79dd4013face5b96bc148674ab6a6b3a09df7d916bb5ec351`, `COLD_HASH = 0x52d43c7c23cb019b86bef9188ba50fcb8cdc098f630e9a5214e6647b273a4cba`, `P256_SOFT_HASH = 0x861fcab33b8882c3e9d109fdeaf29d2c8b62a06079561b1c0b106c1ce04575f4`, `SLH_VERIFIER_HASH = 0xe12f569992d5fe0c2c122e12f661ee1af45c14df882f3c4f37258f42b4207039`.

`TESTNET_CANDIDATE_MANIFESTS["0.15.0"]` is the same `NonCanonicalDeploymentManifest` as `TESTNET_CANDIDATE_K2_MANIFEST` ([`deploy/glaux-k2-testnet-candidate.json`](../deploy/glaux-k2-testnet-candidate.json), `canonical: false`, no recorded chain deployments yet, `COLD_HASH = 0x7b694b0b144a6b8bbc080f81fae2a5e00ee4f4e611aa87e96a3c75e8c85e51b0`). `TESTNET_CANDIDATE_MANIFESTS["0.6.0"]` is the same `NonCanonicalDeploymentManifest` as `TESTNET_CANDIDATE_K1_MANIFEST` ([`deploy/glaux-k1-testnet-candidate.json`](../deploy/glaux-k1-testnet-candidate.json)); it contains the live `v0.6.0` pins with `canonical: false` and records the four live Tier 1 testnets (`arbitrum-sepolia`, `base-sepolia`, `ethereum-sepolia`, `op-sepolia`) under `chains`. Use `TESTNET_CANDIDATE_MANIFESTS["0.5.0"]` for the historical v0.5.0 candidate DAG and `TESTNET_CANDIDATE_MANIFESTS["0.4.0"]` for the historical v0.4.0 DAG and the 2026-12-10 deployments on Arbitrum Sepolia, Base Sepolia, and Ethereum Sepolia. The historical implementations support classical birth. Native `n = 0` PQ birth requires a compatible implementation family such as `v0.6.0` or `v0.15.0`. [Historical receipts and checks](evidence.md#public-testnet-candidate-deployment-canonical-false)

`deploymentInitHash(manifest)` derives the clone creation hash for the supplied manifest. For `v0.6.0` (`k1`), `I` is `0x91cc8B13A3860F6b35DDb2E6860825E833b0dC06` and `initHash(I)` is `0xbd6395082d01ccc117201e039861fec195ca8abc740682d61df84285839a6ce6`. For `v0.15.0` (`k2`), `I` is `0x1F69833dbcf9B90e6aeE54c9a4544b5ec10F5e1d` and `initHash(I)` is `0xe5bb167d0e8a3d6b11b7e1a9b5661bee1823c035c0bc41b0d8f6abba770cf965`.

## Account identity and commitments

An account is an EIP-1167 clone of `GlauxAccount` created with CREATE2 by `NICK`. Its salt is the configuration commitment `c`, so its address depends only on the configuration and the deployment, never on the network ([Specification §5.3](spec/spec-part-02.md#53-configuration-commitment)). For a hybrid birth (`n = 3` or `n = 4`), use the classical hash opening.

```ts
const c = hashOpeningCommitment({ n, slotHashes, pqEpoch, keyIds, salt });
const account = create2Address(c, deploymentInitHash(manifest)); // deployer defaults to NICK
```

- `slotHashes` are the per-slot key commitments that every signer exposes as `signer.slotHash` (`slotHash(kind, key)`).
- `keyIds` are the four post-quantum reserve positions. `keyId(pk)` fingerprints an SLH-DSA public key, and `ZERO_WORD` marks an empty position. `pqEpoch` must be `0` exactly when all four are empty.
- `commitX`, `commitC`, `pqRoot`, `cloneInitCode`, `cloneRuntime`, and `initHash` expose the individual steps. `decodeStateWord` splits the 32-byte `STATE_SLOT` word into `nonce`, `updateNonce`, the flags `modePq`, `lock`, `rotated`, `upgraded`, and `anchored`, the `reserved` bits, and `commitmentHigh`.
- `checkPqVector` enforces the epoch rule of a reserve vector.

The `BirthSegment` of an account is its opening plus one proof of possession per curve key (`birthDigest`, or the readable `GlauxBirth` struct for kind 4) and one SLH-DSA proof per non-empty reserve position (`birthpqDigest`). Do not show the address for receiving until every proof exists ([Specification §5.8](spec/spec-part-02.md#58-atomic-creation-with-full-proofs)).

**Native PQ birth (`n = 0`).** A native account has no curve keys. `computePqBirthCommitment(config)` takes a `PqBirthConfig` (`keyIds`, `initialModule`, `initialModuleCodeHash`, `initPolicyHash`) and returns `keccak256(0x10 ‖ uint8(0) ‖ initialModule ‖ initialModuleCodeHash ‖ initPolicyHash ‖ X)`, with `X` taken over the epoch-one root and zero salt. It rejects duplicate nonzero fingerprints, fewer than two populated positions, or an invalid module triple with `CommitmentError`. `predictPqBirthAddress(config, initCodeHash)` derives the CREATE2 address under `NICK`. `encodePqBirthSegment` and the `PqBirthOpening` / `PqBirthSegment` types encode the matching creation data, with one `birthpqDigest` proof per fingerprint. A zero module triple keeps the address independent of network-specific module code.

## Address claim verification

`verifyAddressClaim(input, options)` checks offline that an address claim, a recovery descriptor, or raw `BirthSegment` bytes (hex or binary) derive the claimed address. It works for hybrid and native births. It recomputes the slot hashes, key IDs, `pqRoot`, `X`, and commitment, then derives the CREATE2 address using the clone init hash. Supply an independent `accountImpl`, `initHash`, or canonical manifest to pin the deployment. A noncanonical manifest alone leaves that check open, even with `allowNonCanonical: true`. It also verifies the birth proofs (`proofs: "all"` by default; `"pq"` skips classical proofs and `"none"` skips all proofs). The result is an `AddressCertificate` whose `status` is `VERIFIED` only when every proof was checked, the deployment was pinned independently, every revealed key matches an independent expectation, and any committed module triple matches independent module expectations. Missing expectations or skipped checks yield `PARTIAL_VERIFIED`, with gaps listed in `unverified`. A mismatched expectation throws `AddressVerificationError`. The certificate covers birth only. It lists network contract code, manifest authenticity, key custody, and post-birth history under `limitations`.

The `glaux-sdk` binary exposes the same check:

```sh
glaux-sdk verify-address --claim claim.json --init-hash 0x… --expect-pq-pk 0x… --expect-pq-pk 0x…
glaux-sdk verify-address --claim - --manifest manifest.json --allow-non-canonical --json
```

Repeat `--expect-curve-key KIND:HEX` and `--expect-pq-pk HEX32` for every revealed key, and pass `--expect-module ADDR:HEX32` and `--expect-init-policy HEX32` for a committed module. `--address` compares the computed address with an independent expectation. Exit `0` covers both certificate statuses and `--json` prints the full certificate. The second example returns `PARTIAL_VERIFIED` for a valid candidate claim without independent key expectations. Exit `1` reports a verification finding (for example `ACCOUNT_MISMATCH` or `BIRTH_PROOF_INVALID[i]`), and exit `2` reports invalid input or usage. See [Errors](#errors) for `AddressVerificationError`.

## Signing digests and typed data

`digests.ts` reproduces every digest the contracts verify ([Specification §5.7](spec/spec-part-02.md#57-signature-domains)):

- **Ballots and votes.** `spendBallot`, `configBallot`, `useropBallot`, `messageBallot`, `reserveConfigBallot`, `moduleConfigBallot`, then `voteDigest` / `voterSigningHash` for one seat. Kinds 1 to 3 sign these 32-byte digests.
- **Readable typed data (kind 4).** `buildEip712TypedData`, `eip712TypedDigest`, `EIP712_TYPES` and `domainSeparator` build the eight readable structs (`GlauxSpendVote`, `GlauxConfigVote`, `GlauxModuleConfigVote`, `GlauxUserOpVote`, `GlauxMessageVote`, `GlauxReserveConfigVote`, `GlauxBirth`, `GlauxConfig`). The domain carries no `chainId`. The network is a field of the struct where it applies.
- **Proofs and post-quantum families.** `birthDigest`, `birthpqDigest`, `configDigest`, `pqcertDigest`, `pqcertkeyDigest`, `pqreservekeyDigest`, `migraDigest`, `pqspendDigest`, `pqmoduleDigest`, `upgradeDigest`, plus the matching `*StructHash` functions.
- **WebAuthn.** `webAuthnChallengeBase64Url` and `buildWebAuthnClientDataJson` produce the challenge and `clientDataJSON` an authenticator must sign.

## Binary codec

Deliver `OP_SET_MODULE = 5` with `encodeConfigCalldata` and index `0`. The `updateAndSpend` encoder and decoder throw `CodecError` for this operation. The base core reverts with `BadEncoding` if it receives such a block.

The account uses a compact, closed calldata format ([Specification §5.6](spec/spec-part-02.md#56-compact-calldata-format)). For every entry point the SDK exports an `encode*Calldata` / `decode*Calldata` pair: `Initialize`, `Spend`, `UpdateAndSpend`, `Config`, `PublishConfig`, `Execute4337`, `Migra`, `PqCert`, `PqSpend`, `PqSetModule`, `Upgrade`, and `GlauxEntry`. It also exports pairs for the embedded structures (`Hdr`, `CurveKey`, `CurveSig`, `CurveOpening`, `HashOpening`, `PqOpening`, `PqSig`, `PqPair`, `PqProofs`, `Calls`, `UpdateBlock`, `BirthSegment`, `UserOpSignature`, `Erc1271Signature`). `ByteReader` / `ByteWriter` and the `read*` / `write*` functions compose them. `encodePqCertificate` / `decodePqCertificate` handle a post-quantum certificate on its own, in the form whose opening is a `PqOpening`, as a Recovery Descriptor stores it.

Decoders are strict. They require the exact length (no trailing bytes), canonical encodings, ordered and distinct positions, and WebAuthn flags with user presence and verification (`assertWebAuthnFlags`). They also reject the obsolete ERC-4337 selector (`OBSOLETE_SEL_EXEC4337`). `rebuildUpdateBlockTransport` re-encodes a signed configuration change for a lagging network without touching what the keys signed.

## Core upgrade calldata

`encodeUpgradeCalldata` and `decodeUpgradeCalldata` handle `SEL_UPGRADE` (`0x0a802238`). Tag `0x00` carries the proposed epoch, expiry (`validUntil`), target, runtime code hash, PQ opening and PQ signature pair. Two distinct current SLH-DSA reserve keys sign the chain-independent `upgradeDigest` or `upgradeDigestFor`, which also binds the account and full PQ root. Tag `0x01` carries nonempty inner calldata for delegation to the preserved PQ scheme. The account rejects reserved inner selectors. [Specification §8](spec/spec-part-03.md#8-code-upgrades)

## Signers

All curve signers implement `CurveSigner`: `kind`, `key`, `slotHash`, `signDigest`, `signVote`, and `signProof`.

| Kind | Constant | Signer classes | Key material |
| --- | --- | --- | --- |
| 1 | `KIND_P256_RAW` | `P256RawSigner` | 64-byte P-256 point |
| 2 | `KIND_P256_WEBAUTHN` | `WebAuthnP256Signer` (software), `BrowserWebAuthnSigner` (`navigator.credentials.get`) | 64-byte P-256 point |
| 3 | `KIND_SECP256K1_RAW` | `Secp256k1RawSigner` | 20-byte address |
| 4 | `KIND_SECP256K1_EIP712` | `Secp256k1Eip712Signer` (local), `Eip1193TypedDataSigner` (`eth_signTypedData_v4` through a wallet) | 20-byte address |

Kind 4 signs only readable typed data and refuses raw digests. Low-S normalization, DER parsing (`parseDerEcdsaSignature`), compact secp256k1 encoding, and the matching `verify*` functions are exported for independent checks.

### SLH-DSA-SHA2-128s

`slhKeygen`, `signSlhDsaSha2_128s` / `verifySlhDsaSha2_128s` (pure mode, empty context, 32-byte digest), `verifyPqSig`, `verifyPqPair`, and `LocalSlhSigner` cover the post-quantum reserve ([Specification §6.1](spec/spec-part-02.md#61-reserve-at-creation)). Signatures are hedged with fresh `opt_rand` unless `deterministic` is set.

**SLH-DSA is stateless.** [`LocalSlhSigner`](../sdk/src/signers/slhDsa.ts) counts signing invocations by public key fingerprint. Before signing a digest or a health check, it waits for `SlhCounterStore.incrementAndPersist(keyId)` to record the next count. Signing stops if the store fails or returns anything other than a positive `bigint`. The count never enters the signature. For spend replay protection, [`pqspendDigest`](../sdk/src/digests.ts) binds the chain ID and the account's on-chain `nonce`.

Use a shared, durable [`SlhCounterStore`](../sdk/src/signers/types.ts) to track each key's [lifetime signing budget](spec/spec-part-02.md#61-reserve-at-creation) across all installations. Never roll it back or let copies sign with independent counters. `LocalSlhSigner` enforces no upper bound, and the [contract cannot observe cumulative use](spec/spec-part-04.md#104-limits-and-qualification-gates); [Specification §6.1](spec/spec-part-02.md#61-reserve-at-creation) requires evidence of enforced per-installation limits and bounded installation count before PQ qualification, so this remains an open qualification requirement. The default `InMemorySlhCounterStore` loses its counts when the process exits. Use it only for tests.

### Encrypted reserve seeds

The SDK exports its seed custody functions from [`pqCustody.ts`](../sdk/src/signers/pqCustody.ts).

`sealPqSeed(seed, { account, slotIndex, factorKind }, key)` returns a JSON-serializable version 1 envelope. The seed is a 48-byte `Uint8Array`. The account is 20 bytes, the slot index is 0 through 3, and the factor kind is `device-enclave`, `cloud-e2e`, `recovery-factor`, or `passphrase`. The envelope exposes the public key, its fingerprint and binding metadata. Keep it separate from the wrapping credential.

WebCrypto encrypts the seed with AES-256-GCM, a fresh 12-byte IV and a 16-byte tag appended to the ciphertext. The additional authenticated data is the UTF-8 encoding of the compact JSON array `["glaux.pq-custody", version, account, slotIndex, fingerprint, factorKind]` in that order. The account and fingerprint use canonical lowercase hex with the `0x` prefix. A 32-byte `Uint8Array` supplies the AES key directly. A nonempty string derives the AES key using PBKDF2-SHA256 with a fresh 16-byte salt and 600,000 iterations. The passphrase factor requires the string form. Other factors support both forms.

| Operation | Result |
| --- | --- |
| `validatePqSeedEnvelope(value)` | Checks the version, fields, sizes, wrapping parameters and public-key fingerprint. Returns a detached envelope. |
| `unsealPqSeed(envelope, key)` | Authenticates the envelope, derives the public key from the decrypted seed and checks both the key and its fingerprint. Returns a fresh seed buffer. Clear it with `fill(0)` after use. |
| `rekeyPqSeedEnvelope(envelope, oldKey, newFactor, newKey)` | Opens the envelope and seals the same seed under the replacement factor with fresh randomness. An unusable replacement credential is refused before decryption, and the new envelope must keep the same public key and fingerprint. Persist the returned envelope. Previously saved copies still open with their original credentials. |
| `openCustodiedSlhSigner(envelope, key, counterStore)` | Returns a verified `LocalSlhSigner` using the supplied `SlhCounterStore`. Match the authenticated account, slot and fingerprint against the wallet's expected reserve before using the signer. |

Schedule [reserve health checks](#before-signing) in the wallet. For operational authorizations, `new SlhAuthorizationJournal(journalStore).sign(record, signer)` reserves the position through `guardBeforeSign` and signs the record's payload hash. Supply the actual operation digest and a durable shared journal store.

`validatePqReserveCustody(slots, 2)` accepts two to four active slots and throws for an invalid policy. Each entry supplies `slotIndex`, a nonzero 32-byte `fingerprint`, `factorKind`, `provider` and a boolean `everyday`. Use a stable lowercase ASCII provider or location identifier (letters, digits, dots, underscores or hyphens, beginning with a letter or digit). Assign the same identifier to factors that depend on the same recovery account or storage location, including across factor kinds. Positions, fingerprints and providers must each be unique. At least two slots must be accessible in everyday use. The wallet supplies these custody facts.

## Gas budgets

Every call in a signed batch carries a `minCallGas` budget that the keys sign. `callGasThreshold(minCallGas, options?)` returns the gas the account must hold before the call: `overhead + m + floor((m - 1) / 63)`, the EIP-150 bound plus `CALL_OVERHEAD` (`39_456`). A call that transfers value to an account with no balance and no code may create it, and the account then requires `CALL_OVERHEAD_NEW_ACCOUNT` (`250_000`) in place of `CALL_OVERHEAD`; pass `{ newAccount: true }` (type `CallGasThresholdOptions`) for such a call. A call with zero value never takes the larger overhead. `options` must be an object with a boolean `newAccount` when given: `null`, an array, an unknown option, or a non-boolean `newAccount` is refused with `CodecError`. `batchCallGasFloor(calls)` returns the floor for a whole batch with the default overhead. `estimateSignedCallGas(provider, call, options)` binary-searches the least budget under which a simulated call succeeds, bounded by `minGas`, `maxGas` (at most `MIN_CALL_GAS_MAX`), and `safetyMarginGas`. A call that depends on an earlier call in its batch needs an explicit budget, because the simulation runs it alone.

## ERC-4337

The immutable Glaux core contracts pin `ENTRYPOINT_V07` (also exported as `ENTRYPOINT`). The Glaux user operation builder and signer target that version. [Specification §7.2](spec/spec-part-03.md#72-erc-4337-spending)

`@glaux-eth/sdk/viem` provides a viem-compatible smart account and a bundler client for EntryPoint v0.7. See the [package README](../sdk/README.md#viem-smart-account-and-bundler-client) for usage.

| Function | Purpose |
| --- | --- |
| `buildUserOperation` | Assemble a `PackedUserOperation` with `callData = SEL_EXEC4337 ‖ expectedConfig ‖ expectedUpdateNonce ‖ Calls` |
| `signUserOperation` | Collect two curve votes on `GlauxUserOp(userOpHash, validUntil)` and encode the signature |
| `computeUserOpHash`, `hashPackedUserOperation` | The EntryPoint v0.7 `userOpHash` |
| `packAccountGasLimits` / `unpackAccountGasLimits`, `packGasFees` / `unpackGasFees` | The packed 32-byte gas words |
| `encodePackedUserOpForRpc` | The on-chain packed JSON-RPC form (`nonce` and `preVerificationGas` as hex quantities) |
| `encodeUserOpForBundlerRpc` | The ERC-4337 v0.7 bundler JSON-RPC form with split `factory`/`factoryData`, gas, fee, and `paymaster*` fields |
| `buildGlauxInitCode` | `entry ‖ c ‖ birthLen ‖ BirthSegment` for an undeployed account |
| `recoverFromAA10` | After an `AA10` ("sender already constructed") rejection, classify the account as `undeployed`, `deployed_unanchored`, `anchored`, or `blocked_state` and rebuild the operation accordingly |

Only an account with no post-quantum fingerprint (`m = 0`) can be created by a user operation. Any other birth is refused with `CommitmentError` and must be created through the entry contract in a native transaction.

### EntryPoint v0.8 and v0.9 hashing

These helpers support off-chain tooling and future deployments:

| Function | Purpose |
| --- | --- |
| `userOpHashForVersion(op, chainId, version, options?)` | Select `"0.7"`, `"0.8"`, or `"0.9"` explicitly. Set `options.entryPoint` for a custom deployment, including custom v0.9 deployments. |
| `userOpHashV08(op, chainId, entryPoint?, options?)` | Compute the EIP-712 digest with `ENTRYPOINT_V08` by default. Passing the canonical `ENTRYPOINT_V09` address selects the v0.9 paymaster rules. |
| `entryPointDomainSeparator(entryPoint, chainId)` | Compute the EIP-712 domain separator using name `ERC4337`, version `1`, the chain ID and the EntryPoint address. |
| `packedUserOpStructHash(op, options?)` | Compute the v0.8 EIP-712 struct hash, which covers all of `paymasterAndData` and omits the account signature. |

For v0.8 and v0.9 operations with the EIP-7702 `initCode` marker, supply the sender's nonzero delegate at execution time in `options.eip7702Delegate`. The hash uses that address in the marker's place.

For a v0.9 operation that will carry a paymaster signature, hash it with a non-empty placeholder signature followed by its matching two-byte length and the magic suffix `0x22e325a297439656`. The v0.9 hash omits the non-empty signature and its length but includes the magic. A zero-length placeholder leaves the length word in the hash and changes the digest when a real signature replaces it. [Reference encoder tests](../sdk/test/erc4337-v08.test.ts)

## ERC-1271 and ERC-6492

A message signature is `validUntil ‖ CurveOpening ‖ CurveSig ‖ CurveSig`: two current keys vote on `GlauxMessage(chainId, hash, validUntil)` ([Specification §7.3](spec/spec-part-03.md#73-message-signatures)). It is bound to one network and leaves no nonce on chain, so it remains an authorization until it expires.

- `signErc1271Message` produces it. `verifyErc1271Onchain` asks a deployed account through a zero-value `eth_call` (with optional `options.from` for sender-aware `isValidSignatureWithSender` modules) and accepts only the exact `ERC1271_MAGIC` word. `encodeIsValidSignatureCalldata` exposes the calldata.
- `buildGlauxErc6492Signature(entry, birth, innerSignature)` wraps it for an account that does not exist yet: the factory is the entry contract and the factory calldata is `c ‖ birthLen ‖ BirthSegment`. Only `m = 0` births with a zero salt are accepted, and the inner signature must carry a non-zero `validUntil`.
- `verifyErc6492Offchain(provider, signer, hash, signature, options)` rejects a malformed ERC-6492 wrapper on a deployed account with `MALFORMED_ERC6492_WRAPPER`. For a valid wrapper, it unwraps the signature, ignores the factory, and passes `innerSignature` to `verifyErc1271Onchain`. If that check fails and the deployed account is a matching clone with zero state (still uninitialized), verification falls through to the ERC-6492 path. On that path, `validatorAddress` selects an ERC-6492 validator contract, and `entry`, when supplied, pins the factory. Without `validatorAddress`, local verification requires both `entry` and either `initHash` or `impl`. Missing `entry` returns `ENTRY_REQUIRED`, and missing both `initHash` and `impl` returns `INIT_HASH_REQUIRED` once `entry` is supplied.
- `wrapErc6492Signature`, `unwrapErc6492Signature`, and `isErc6492Signature` handle the canonical `abi.encode(address, bytes, bytes) ‖ ERC6492_MAGIC` wrapper strictly.

## Anti-equivocation journal

Two different authorizations for the same `updateNonce`, post-quantum root, module epoch, or core upgrade epoch can fork the account across networks ([Specification §10.5](spec/spec-part-04.md#105-client-and-contract-obligations)). `guardBeforeSign(store, record, signFn)` reserves the record's position in a `JournalStore` and calls `signFn` only once the store has durably recorded this exact payload. A position that holds another payload raises `EquivocationError`, and nothing is signed. Re-signing the same payload is allowed. `journalPositionKey` names a position, and `InMemoryJournalStore` is a test store. A production store must make the check and the write one atomic, durable step. See [journal before signing](client-guidance.md#1-journal-before-signing-and-prevent-equivocation).

An `UpgradeJournalRecord` uses `kind: "upgrade"` and records `account`, proposed epoch `n`, mandatory `currentEpoch`, `target`, `codeHash`, `validUntil`, and `pqRoot`. The journal requires `currentEpoch < n <= currentEpoch + 2^16`. A durable store reserves the position and updates the account's highest reserved upgrade epoch atomically, returning `highestUpgradeEpoch`.

### Node file journal

Import `FileJournalStore` from `@glaux-eth/sdk/node` with ESM or CommonJS. The main package has no filesystem dependency. Pass `new FileJournalStore(path)` to `guardBeforeSign` or `SlhAuthorizationJournal`. This synchronous reference adapter is for small journals on one host. Use a private, existing directory on a local filesystem supporting exclusive file creation, atomic rename and directory `fsync`. Every signer for the account must use the same path.

Each reservation takes an exclusive `<path>.lock`, reloads the file and replays its records through the SDK's reservation rules. A new upgrade takes `max(currentEpoch, highestReserved) + 1`. Only the highest epoch can renew, with a strictly later `validUntil` and unchanged account, target, code hash and PQ root. A write returns the pre-write `previousUpgrade` checkpoint or `null` for the first reservation. Identical retries return `existing` and the current maximum for upgrades.

The store commits records and upgrade checkpoints atomically and durably. It writes them together to a private temporary file in the same directory, syncs the file, renames it over the journal and syncs the directory. An identical retry also syncs the directory in case a previous sync failed after rename. A failed signature leaves its reservation intact. `get(key)` and `highestUpgradeEpoch(account)` reload the last published snapshot.

A new journal can start empty on first use. Once the store has loaded or written a journal, it refuses to sign if the file disappears. When reopening an established journal after a restart, use `new FileJournalStore(path, { requireExisting: true })` so a missing file fails closed from the first read. Malformed records, duplicate reservations, inconsistent checkpoints and checksum failures stop signing. The checksum detects accidental damage. Protect the file against deletion, tampering and rollback separately. Contention fails immediately. After a crash, stop all writers, verify the journal and remove only the abandoned lock before retrying. The lock records a PID for diagnosis. Its age or PID alone cannot prove the writer has stopped.

### Cross-format journal checks

The recovery CLI `sign-update` defaults to an account-scoped journal under `XDG_STATE_HOME` (or the user’s default XDG state directory). Use `--sdk-journal SDK_PATH` to check a separate existing SDK journal before signing.

In Node, choose the SDK and recovery paths explicitly. Import `FileJournalStore` and `assertNoRecoveryJournalConflict` from `@glaux-eth/sdk/node`. For a classical update, reserve the account, `updateNonce` and configuration digest in the SDK journal, then check the recovery journal inside the pre-sign callback.

```ts
await guardBeforeSign(
  new FileJournalStore(sdkJournalPath),
  { kind: "update", account, updateNonce, payloadHash: configDigest },
  () => {
    assertNoRecoveryJournalConflict(recoveryJournalPath, {
      account, updateNonce, configDigest, updateIdentity,
    });
    return signUpdate();
  },
);
```

Derive `configDigest` from the exact intent being signed. Supply `updateIdentity` when available to also compare the base commitment, PQ root and old salt. The recovery file must exist and pass validation. Serialize writers across both tools for the entire reserve, cross-check and sign sequence. A failed cross-check stops signing and leaves the reservation intact.

## EIP-5792 wallet calls

`GlauxEip5792Adapter` implements `wallet_getCapabilities`, `wallet_sendCalls`, and `wallet_getCallsStatus` at `EIP5792_VERSION` `2.0.0` for the accounts of one integrator. Every option is explicit:

- `chains`: per network, a `chainId`, an EIP-1193 `provider` (its `eth_chainId` is checked before each use), a `manifest` that records a deployment on that network (`allowNonCanonical: true` is required for a non-canonical manifest), and optionally a paymaster. A manifest whose `chains` does not name the `chainId` is refused with `CodecError`. The candidate `0.6.0` manifest records chain IDs `11155111`, `421614`, `84532`, and `11155420` (with `{ allowNonCanonical: true }`). The historical v0.4.0 manifest records chain IDs `421614`, `84532`, and `11155111`.
- `getAccountStatus(account, chainId)`: whether the account is anchored, how many post-quantum fingerprints its birth holds, and whether the network lags the signing configuration. It also supplies `qualifiedCoreHash` and `qualifiedSchemeHash` for supported replacement cores and PQ schemes. It returns `undefined` for accounts the adapter does not act for.
- `sendNativeSpend`, `sendUpdateAndSpend`, `sendUserOperation`: integrator callbacks that sign and submit. At least one is required. The adapter itself holds no key and sends nothing.

Discovery and submission check clone state and live code at a pinned block. An upgraded clone needs an admissible replacement core matching `qualifiedCoreHash`. An upgraded clone in PQ mode also needs an admissible scheme matching `qualifiedSchemeHash`. An unupgraded migrated clone uses scheme-specific execution calldata, so the adapter does not offer atomic `wallet_sendCalls` for that clone.

For eligible accounts the adapter reports `atomic: { status: "supported" }`. It reports `paymasterService` only where a paymaster is configured and the account can use the ERC-4337 lane. A batch goes through the native lane (`SEL_SPEND`, or `SEL_UPDATE_SPEND` on a lagging network, with gas paid by an external submitter) or through the ERC-4337 lane (`SEL_EXEC4337`, with gas paid by the account's prefund or a paymaster). Status is read from the account's `Executed(digest)` log or the EntryPoint `UserOperationEvent`. Refusals throw `Eip5792RpcError` with the standard codes (`EIP5792_ERR_*`). Bundle ids derived by the adapter encode the network, the lane, and the transaction or user-operation hash (`encodeEip5792BundleId` / `decodeEip5792BundleId`). The registry of submitted batches defaults to memory. Pass a `FileEip5792Store` from `@glaux-eth/sdk/node` as `bundleStore` to persist submitted batch status across restarts.

## Migration from an externally owned account

`planEoaSweep(params)` plans, but never signs or sends, the transactions that move assets from an EOA to its new account. The order is ERC-20 `transfer`, ERC-721 `safeTransferFrom`, ERC-1155 `safeTransferFrom`, and finally the native transfer. Before it plans anything, it requires the following:

- `birthConfirmedPersisted: true`: the birth must already be stored durably, so the account remains creatable.
- `targetClone` must equal the address the birth commits to under `initHash` or `impl`, and every proof in the birth must be valid for that address.
- With a `provider`, the planner reads all code and state at one pinned block. The clone must be absent, or be an untouched or initialized, unlocked, non-upgraded clone of the implementation. Every token must have code. The planner rejects any `0xef01` delegation prefix on the destination clone, its module and all token contracts (`isEip7702DelegationCode`, `assertNotEip7702Delegated`).

Only the source EOA may be delegated. Inspect `EoaSweepPlan.source` (type `SweepSource`) before signing.

| Source observed | `source` | `onchainChecked` |
| --- | --- | --- |
| Empty code (`0x`) | `{ kind: "eoa", warnings: [] }` | `true` |
| `0xef0100` followed by exactly one nonzero 20-byte address | `{ kind: "eip7702", delegate, warnings: ["DELEGATED_SOURCE"] }` | `true` |
| No provider | `{ kind: "unchecked", warnings: [] }` | `false` |

For `source.kind === "eip7702"`, `source.delegate` is the lowercase address from the designator. An exact `0xef0101` designator signals retired ECDSA authority and raises `CommitmentError` because the old key can no longer sign the sweep. A zero delegate, malformed designator or any other nonempty source bytecode also raises `CommitmentError`. Without a provider, the caller must verify chain state, including any source delegation.

**Show `DELEGATED_SOURCE` before signing.** The delegation remains active and can authorize other asset movements until revoked. The planner adds no calls to the delegate, authorization lists or revocations. The sweep transfers assets to the clone without granting the delegate any Glaux authority.

## Personal vault workflows

`GlauxVault` coordinates birth, migration from an EOA, and multichain catch-up. The caller submits transactions and verifies receipts.

1. Call `GlauxVault.connect(options)` with a chain ID, deployment manifest, and an EIP-1193 wallet provider or the `rpc`, `account`, and `signer` combination. For the pre-canonical manifest, set `allowNonCanonical: true`. Supply `VaultPersistence` for durable descriptor storage and a shared durable `JournalStore` for signed fanout history.
2. Call `prepare(policy)` to gather birth proofs and return a `PreparedVault` with the predicted address, commitment, birth record, recovery descriptor, and PQ status. Set `mode: "classical"` for curve seats with an optional PQ reserve, or `mode: "pq"` with the connected funding account as `sourceAccount` and at least two distinct SLH-DSA signers for native `n = 0` birth. The historical `0.4.0` and `0.5.0` implementation families are rejected for native PQ birth.
3. Call `verify(prepared)` to verify the descriptor and CREATE2 address and check any existing clone runtime. Call `persist(prepared)` before planning. It checks an independent read back from `VaultPersistence` before setting `birthPersisted`. After reconnecting, use `restore(address)` to reload and verify the stored birth without collecting new proofs.

Call `planSweep(params)` to plan token transfers and optionally sweep the remaining native balance last. Supply `native.maxFeePerGasWei` to reserve execution fees against the planned gas limits. Set `native.extraReserveWei` to a total allowance in wei for the remaining transactions' extra fees, such as OP Stack or other rollup L1 data fees. The planner includes this allowance once in `gasReserveWei`. Use `confirmSweep(plan)` immediately before signing. It rechecks the wallet connection and reads the source delegation, destination clone and module, token contracts, and any native sweep balance and gas budget at a freshly pinned block. A failed check invalidates the plan.

Call `planFanout({ targets, descriptor })` with observed target states. The optional descriptor must retain the exact birth and can carry newer signed history. The vault checks it against its deployment manifest and records the history in the journal before returning the plan. Bootstrapping on an unanchored chain goes through the pinned `GlauxEntry` deployment. Check its code on the target network before sending and verify the resulting state or applicable events before recording completion. [Multichain catch-up](#multichain-catch-up)

Use `resume({ plan, completed })` with the current vault's plan and step IDs from independently verified successful receipts. Each fanout step covers all actions for one target. After reconnecting, restore the birth and rebuild the plan from the same intent and fresh state. For a sweep, pass `completed` to `planSweep` so it estimates the budget for the pending transfers.

## Recovery

The recovery modules rebuild an account from non-secret records and public chain data. Every value a provider returns is untrusted and parsed strictly, and every read of one run is pinned to one block. See the [recovery walkthrough](recovery-walkthrough.md) for the procedure.

The offline `glaux-sdk pq-recovery` command plans, signs and assembles recovery operations. See the [package README](../sdk/README.md#post-quantum-recovery-cli) for its subcommands and journal rules.

**Recovery Descriptor.** A descriptor of schema `glaux.recovery-descriptor.v1` (`DESCRIPTOR_SCHEMA`) is a `RecoveryDescriptor`: the deployment (`DeploymentRef`), the birth (`BirthRecord`), the ordered signed updates (`UpdateRecord`), the reserve changes of certificates (`PqChangeRecord`), and one pinned state per network (`NetworkSnapshot`). It holds no key or secret. In a descriptor, `chain_id` and `block_number` are `bigint`.

A `PqChangeRecord` holds `after_update_nonce`, `pq_epoch`, `key_ids`, and an optional `certificate`: the signed certificate behind the change, as hex of one `PqCertificate` under the `PqOpening` of the reserve it replaces. The JSON text writes `certificate` right after `key_ids`, and only when the change carries one. Replay binds it to the history: the opening must open the current reserve, the certificate must install exactly `key_ids`, the pair must name two distinct keys of the current reserve in increasing position, and every possession proof must carry the public value of the fingerprint it adds. With signature checks, the pair signatures over `GlauxPqCert(oldPqRoot, newPqRoot)` and every possession proof must verify, and a change without a certificate is refused with `CommitmentError`. A record written before certificates were recorded omits the member and replays only with `verifySignatures: false`.

| Function | Purpose |
| --- | --- |
| `parseRecoveryDescriptor(text)` | Scan JSON text strictly (never with `JSON.parse`) into a `RecoveryDescriptor` |
| `serializeRecoveryDescriptor(descriptor)` | The deterministic JSON text of a descriptor |
| `validateDeployment(deployment, trustedManifest?)` | Check the deployment alone, optionally pinned to a trusted manifest |
| `validateRecoveryDescriptor(descriptor, options?)` | Replay the history from the birth, verifying every signature unless `verifySignatures: false`, and return the `DerivedHistoryState`. Without signature checks, a certificate that is present is still bound to the history. |
| `parseChangeCertificate(change)` | Decode the certificate of one `PqChangeRecord` to exact length: `CodecError` for malformed bytes, `CommitmentError` for a change without one. It checks nothing against a history. |
| `mergeRecoveryDescriptors(base, incoming, options?)` | Merge two descriptors of one account into one validated, frozen descriptor, refusing equivocation. Two records of one `pq_epoch` must install the same `key_ids` (otherwise `EquivocationError`); the merge keeps the lower `after_update_nonce`, a signed certificate wins over none, and of two certificates the smaller encoding is kept. |

**Chain evidence.** `resolvePinnedBlock(provider, toBlock?, expectedHash?)` returns the `PinnedBlock`. `verifyCloneAtBlock(provider, account, deployment, trustedManifest?, blockTag?)` checks that the account is a clone of the deployment and returns its `OnChainState`. `decodeConfiguredLog`, `decodeKeyChangedLog`, `decodePqChangedLog`, and `decodeUpgradedLog` decode the account events of an `RpcLog`. `decodeUpgradedLog` reads the epoch, target and runtime code hash from `Upgraded(uint32,address,bytes32)`. On an upgraded account, the pinned storage read reports the active core through `moduleAddress`, `moduleEpoch`, and `moduleCodeHash` and reads the separate scheme record from `Q,H` (`PQ_SCHEME_SLOT` and `PQ_SCHEME_HASH_SLOT`) as `schemeAddress`, `schemeEpoch`, and `schemeCodeHash`. `extractTxArtifacts(tx, account, deployment)` returns what an `RpcTx` carries for one account (`TxArtifacts`), the certificates of its post-quantum certificate (`SEL_PQ_CERT`) and MIGRA (`SEL_MIGRA`) calls included (`certificates`, each in the `PqOpening` form a descriptor stores), from direct calls, entry calls, Multicall3 batches (`extractMulticallInnerCalls`), and EntryPoint `handleOps` / `handleAggregatedOps`. For an EntryPoint transaction, `userOpOutcomes(logs, sender)` and `settleUserOps(artifacts, outcomes)` keep only the execution artifacts of user operations that succeeded (`decodeUserOpEventSuccess`).

**Reconstruction and discovery.**

| Function | Purpose |
| --- | --- |
| `reconstructChainState(options)` | Rebuild the history of `options.account` from its logs (`ReconstructChainOptions`), and check that it validates as a descriptor and ends in the state the clone holds at the pinned block. Returns a `ChainAccountView`. Each reserve change takes its certificate from the calldata of the transaction that emitted its `PqChanged`; a transaction whose certificates and `PqChanged` events disagree is refused with `CommitmentError`, and a `PqChanged` with no certificate in its calldata raises `GlauxError` (that certificate has to come from a descriptor). |
| `reconstructWithDescriptor(options)` | `reconstructChainState`, then merge with the caller's `options.descriptor`. A snapshot of the same network ahead of the chain (`update_nonce`, `pq_epoch`, `mode_pq`, or, without `toBlock`, a later block) is refused with `CommitmentError` as a provider rollback. Another hash for the pinned block is refused with `EquivocationError`. |
| `discoverAccountsByTopic0(options)` | Verified copies with `ANCHORED` set and both `MODE_PQ` and `UPGRADED` clear whose `Configured` event opens their address (`DiscoveryResult`) |
| `discoverAccountsBySlotHash(options)` | Verified classical copies that emitted `Discover` for a requested slot hash and still hold it at the pinned block (`SlotHashDiscoveryResult`) |
| `discoverAccount(options)` | The `ChainAccountView` of `options.account`, or else of the single verified clone that matches the most `options.slotHashes`. A tie is refused. |

Both log scans verify the clone and require `ANCHORED` set and both `MODE_PQ` and `UPGRADED` clear at the pinned block before reading the emitter's signed history. Treat logs as locators, including when `moduleEpoch > 0`, since delegated code can emit logs at the account address. For native, migrated, or upgraded accounts, use known-address reconstruction.

The discovery functions take `DiscoverOptions`, and every options object refuses unknown keys. A candidate whose event or code does not authenticate is only counted in `metrics.rejectedCount`, while a provider failure is rethrown. Malformed input raises `CodecError`, a history the account rules reject raises `CommitmentError`, and two records for one position raise `EquivocationError`. The following raise the base `GlauxError`: an inconsistent or incomplete provider answer (a pending transaction that emitted logs, a missing transaction or receipt, a log outside the request), an anchored account whose birth is outside the scanned blocks, `reconstructWithDescriptor` on a chain that shows no birth, and a `discoverAccount` search that finds no account or a tie.

## Encrypted recovery after history pruning

`verifyEip4444Completeness(descriptor)` checks the birth segment, signed update blocks and signed reserve changes through the highest counters evidenced by the descriptor or its snapshots. Birth and `INIT_RESERVE` can establish a reserve epoch without a certificate. An optional `migra` member on the descriptor or a snapshot preserves full migration calldata, including any certificate prefix and the signatures authorizing the module. Validation binds these authorizations to the account and its historical reserve.

The report contains `hasBirthSegment`, `missingUpdateNonces`, `missingPqEpochs`, `headUpdateNonce`, `headPqEpoch` and `headPqRoot`. A `complete` result requires successful offline signature verification. An incomplete report gives the claimed head and identifies gaps. More than one million missing positions in either list raises `CodecError`. A newer update absent from both history and snapshots requires independent evidence to discover.

`encryptRecoveryBackup(descriptor, secret)` serializes and validates the descriptor and returns a JSON-safe `glaux.encrypted-backup.v1` envelope. Its account is public and bound to the AES-256-GCM authentication tag. Each encryption uses a fresh 12-byte IV. Supply a 32-byte `Uint8Array` for a raw key or a nonempty string for a passphrase. Passphrases use PBKDF2-SHA256 with a fresh 16-byte salt and 600,000 iterations by default. The `kdfIterations` option accepts integers from 100,000 through 10,000,000. The upper bound limits work requested by an unauthenticated envelope.

`decryptRecoveryBackup(envelopeOrJson, secret, options?)` authenticates, strictly parses and validates the descriptor. A wrong secret or modified ciphertext fails authentication. Supply `trustedManifest` to pin the deployment and `allowNonCanonical: true` to opt into a test manifest. On either operation, `validate: false` skips signed-history replay. The envelope uses built-in WebCrypto in Node.js 20+ or a browser secure context.

## Recovery capsules

A recovery capsule puts a Recovery Descriptor and a hash chain over every state of its history in one binary frame. Its schema is `glaux.recovery-capsule.v1` (`CAPSULE_SCHEMA`). A wallet can compare a capsule with the account's storage at one block without reading logs. [`recovery/capsule.ts`](../sdk/src/recovery/capsule.ts)

The frame is `"GLXC" || uint32 big-endian body length || canonical ASCII JSON body`, and `CAPSULE_MAGIC` holds the four magic bytes. `MAX_CAPSULE_FRAME_BYTES` (2 MiB, including the 8-byte header) bounds the frame. `MAX_CAPSULE_LINEAGE_STEPS` (256) bounds the transitions after birth, so `lineage` has at most 257 entries.

Each lineage entry records the state after the birth, a signed update or a reserve certificate. Its `checkpoint_digest` is a domain-separated SHA-256 digest that covers `prev_digest`, the digest of the entry before it (the zero word at birth). `head_digest` is the last checkpoint digest, and `capsule_digest` covers every other field of the capsule.

| Export | Purpose |
| --- | --- |
| `buildRecoveryCapsule(descriptor, options?)` | Replay the history with every signature verified and return a `RecoveryCapsule`. Options are `trustedManifest` and `allowNonCanonical`. |
| `encodeRecoveryCapsule(capsule)` | Return the frame bytes. It checks the shape and recomputes no derived field. |
| `decodeRecoveryCapsule(frame)` | Require the exact canonical bytes, replay the history without signatures and recompute every derived field. The result is not authenticated. |
| `verifyRecoveryCapsuleOffline(frame, options)` | Require `expectedGenesisCommitment` and verify every signature unless `verifySignatures: false`. Returns a `VerifiedRecoveryCapsule` with `capsule`, `derivedState`, `lineageDigests` and `freshness`. |
| `verifyRecoveryCapsuleLive(frame, options)` | Verify offline, then compare the history with the account at one pinned block. Signature verification cannot be disabled. |

Live verification takes a `provider` that accepts EIP-1898 block hash selectors. Set `toBlock` or `blockTag` to choose the block. The supported tags are `finalized` (the default), `safe` and `latest`. `expectedBlockHash`, `expectedHeadCommitment` and `expectedHeadPqRoot` pin values obtained from another source. `failOnStaleOrDiverged` defaults to `true`.

| `freshness.status` | Meaning |
| --- | --- |
| `offline_unverified_freshness` | No chain read. Offline verification always returns this status. |
| `live_fresh` | The account matches the capsule head. This is the only status with `fresh: true`. |
| `chain_lagging` | The copy is behind the capsule. It may have applied updates and reserve certificates in a different order. The verdict reports `matchedLineageIndex`, `aheadByUpdates` and `aheadByPqEpochs`. [Multichain catch-up](#multichain-catch-up) can advance the copy. |
| `unanchored_counterfactual` | The account is not initialized on this chain. |
| `stale_against_chain` | The chain is ahead of the capsule. Throws `StaleCapsuleError`. |
| `diverged_from_chain` | The chain state does not fit the signed history. Throws `EquivocationError` or `CommitmentError`, or `StaleCapsuleError` for an unknown PQ root at the head update nonce. |

The last two statuses are returned instead of thrown with `failOnStaleOrDiverged: false`. `live_fresh` covers the configuration, the PQ root and the core upgrade. It also checks the classical policy record for any anchored classical copy at or below the head update nonce (including update nonce `0`) before a core upgrade. In PQ mode, read the installed policy module separately using the `schemeAddress`, `schemeEpoch` and `schemeCodeHash` returned by `verifyCloneAtBlock`. A provider that serves an old block can make an old capsule look fresh, so pin values from an independent source or keep a durable store.

### Accepted capsule heads

`new RecoveryCapsuleGuard(store?)` accepts capsules of an account only in the order of its history. `acceptOffline` and `acceptLive` take the options of the matching verification function, and both refuse `verifySignatures: false`. After verification, a capsule that leaves the stored history raises `EquivocationError`. One that does not extend it, including a second copy of the accepted capsule, raises `StaleCapsuleError`. The stored head stays unchanged in both cases. `acceptLive` never stores a stale or diverged capsule.

The default `InMemoryCapsuleStore` loses its heads when the process exits. A custom `CapsuleLineageStore` provides `get(account)` and `put(head)`, and a durable store must persist the head before `put` completes. Guards sharing a store instance serialize head updates for each account. A store shared by several processes has to compare heads under its own lock.

On Node.js, import `FileCapsuleStore` from `@glaux-eth/sdk/node`. `new FileCapsuleStore(path, options?)` takes `FileCapsuleStoreOptions = { requireExisting?: boolean }`. The file has schema `glaux-capsule-store/v1` and a SHA-256 checksum. Each write takes an exclusive `<path>.lock` containing the writer's PID, compares the stored history again, replaces the file atomically through a synced temporary file with mode `0600` and syncs the directory with `fsync`.

The store refuses a corrupt file, a symbolic link, a file with several hard links and a busy lock with `GlauxError`. A lock left by a crash remains until an operator stops every writer and removes it. By default the first write creates the file, and a file that later disappears is an error for that instance. Pass `{ requireExisting: true }` when reopening a store after a restart. The checksum detects damage. Protect the file against tampering and rollback separately.

## Multichain catch-up

`planMultichainFanout(descriptor, targets, options?)` verifies the signed descriptor once and returns a plan for each target in input order. Supply the observed `chainId`, `anchored`, `updateNonce`, `pqEpoch`, `modePq`, and optionally `currentRoot` (the PQ root at that epoch) and `commitmentHigh`. Read each copy at a single block. The planner accepts the same manifest pinning options as backup decryption.

Set `MultichainCopyStatus.commitmentHigh` to `bytesToHex(uintToBytes(decodeStateWord(word).commitmentHigh, 32))`. The decoded high 192 bits are left-padded with zeros. If the full commitment is known, the planner also accepts that exact 32-byte hash. Both forms require lowercase hex with a `0x` prefix. Malformed values raise `CodecError`. Without this field, identical counters and roots can hide divergent classical updates.

For a classical copy, the planner combines the slots and salt at the reported update nonce with the reserve at the reported PQ epoch. A migrated copy freezes the classical commitment before migration, so an earlier installed reserve can also match. Native PQ birth and unanchored copies require a zero word when supplied.

Supply `module`, `moduleCodeHash`, `moduleEpoch`, and `initPolicyHash` for a copy with module history, including after revocation. The planner checks these against the signed history at the reported update nonce. For an `upgraded` copy, supply its core epoch, target and code hash alongside the preserved scheme address and code hash. An upgraded copy needs matching signed tag-0 `upgradeCalldata`. Missing or conflicting authorization yields `diverged`. A copy that reports the base core also yields `diverged` if its snapshot records an upgrade.

`copyStatusFromOnChainState(chainId, state, pqEpoch, initPolicyHash?)` maps an `OnChainState`, such as the result of `verifyCloneAtBlock` at a pinned block, to a frozen `MultichainCopyStatus` without any RPC call. It carries over `anchored`, `updateNonce`, `modePq` and `upgraded`, sets `currentRoot` to `state.pqRoot` and left-pads the 24-byte `commitmentPrefix192` to the 32-byte `commitmentHigh`. `OnChainState` carries no PQ epoch, so establish `pqEpoch` separately.

- **Upgraded copy.** `moduleEpoch`, `moduleAddress` and `moduleCodeHash` become `coreEpoch`, `coreTarget` and `coreCodeHash`. `schemeAddress`, `schemeEpoch` and `schemeCodeHash` are copied, and `initPolicyHash` is ignored.
- **Other copies.** `moduleAddress`, `moduleEpoch` and `moduleCodeHash` become `module`, `moduleEpoch` and `moduleCodeHash`, with `initPolicyHash` included when supplied.

| Target status | Meaning |
| --- | --- |
| `catch_up` | Send the listed actions in order using each action's `to` and `calldata`. An untouched or otherwise unanchored target starts with an `initialize` action addressed to the pinned `GlauxEntry`, which can deploy and anchor the clone in one transaction. Subsequent `config`, `pq_cert`, `migra` and `upgrade` actions go to the account as needed. |
| `synced` | The copy has all applicable updates, certificates and requested transitions. A migrated copy retains its classical update nonce. |
| `diverged` | The target's observed state, including module state, cannot be reconciled with the signed history and supplied authorizations. The plan includes a reason and zero actions. |

Each ordinary configuration update retains its signed fields. Its transport opening changes when the target received certificates in a different order. `INIT_RESERVE` advances the update nonce and reserve epoch together. Each `pq_cert` action carries at most four consecutive certificates. Classical copies need current slot hashes and salt in the opening, while migrated copies use the reserve opening stored in the descriptor. The planner verifies authorizations offline. Submitters fetch live state and send calls in the returned order.

Set `eagerMigra: true` to replay the descriptor’s signed `migra`, or supply signed `migraCalldata` explicitly to request migration and override the descriptor. Replay requires the current calldata format. The planner batches preceding certificates as needed and can trim certificates from MIGRA that the copy already received.

Supply signed tag-0 `upgradeCalldata` for core activation. The planner schedules it at its signed reserve epoch and puts MIGRA first when both transitions share that reserve. A copy already past the upgrade’s signed PQ epoch cannot apply it and is `diverged`. An upgrade at the already-installed epoch must match the installed target and code hash. Pass `now` in Unix seconds to reject an authorization past its expiry. Submitters recheck the expiry and deployed code on the destination before sending calls.

## Passkey relying-party audit

Pass one record per classical slot to `auditPasskeyRpIds`. A slot may supply an ASCII DNS hostname in `rpId`, WebAuthn `authenticatorData`, or both. `normalizeRpId` lowercases the name and strips one trailing dot. Schemes, ports, paths, wildcards, IP address literals (an all-numeric final label), invalid labels and surrounding whitespace raise `CodecError`. Authenticator data must contain at least 37 bytes. Its first 32 bytes must match SHA-256 of the normalized hostname when both are supplied.

`slotHashes` lists the observed hashes by slot index. `correlatedGroups` identifies distinct indices sharing one hash. `assertNoCorrelatedRpIds` throws `CommitmentError` on a collision. Slots without evidence contribute no hash. The audit measures relying-party reuse only.

## Independent clear signing

`inspectAccountCalldata(calldata, options?)` decodes the account selector and consumes the complete compact payload. Its `calls` expose the target, value in wei, minimum call gas and raw data. Recognized ABI methods expose their arguments. The display includes the amount in base units and, when `tokenLabels` supplies the contract's symbol and decimals, a formatted token amount. Labels come from the caller. A familiar selector describes a call's encoding and carries no guarantee about the target's implementation.

The display recognizes native transfers, ERC-20 transfers and allowances, NFT operator approval and Permit2 approval. For ERC-20 approval and allowance increases, an amount of at least `2^255` triggers `UNLIMITED_APPROVAL`, as does a Permit2 amount of `2^160 - 1`. Unknown selectors and malformed ABI arguments produce `BLIND_CALLDATA`. Self-calls, configuration changes, migration and module changes carry explicit risk flags.

`verifyClearSigningIntent({ calldata, account, chainId, expectedSelector, expectedDigest, ...context })` recomputes digests with the SDK's signing primitives. Supply trusted current state from the independent signing device. A spend needs its current `nonce`, a configuration block needs the pre-update `updateNonce`, and a module change needs the pre-change `moduleEpoch`. ERC-4337 signing needs the full `userOperation` and its signed expiry (or `validUntil` for an unsigned operation). For a certificate batch, `modePq` selects the expected opening grammar.

For tag `0x00` activation, pass both `currentEpoch` and `currentPqRoot` read from the same account state. The verifier checks the opening against the full root and enforces `currentEpoch < n <= currentEpoch + 2^16`. If either value is missing, it reports that field in `missingContext` and produces no activation digest. A supplied `expectedDigest` then fails verification. For tag `0x01`, use `expectedSchemePayload` to compare the exact inner bytes.

The result includes `displayLines`, `risks`, the ordered `digests`, and `callsHash` for operations carrying calls. `missingContext` identifies inputs needed for digest reconstruction. A supplied `expectedDigest` requires a matching primary digest. For an update-and-spend or a migration carrying certificates, that primary digest covers the final spend or migration. Review each preceding authorization separately. A multi-certificate batch has one digest per certificate. As on chain, each certificate must open the PQ root left by the previous one (outside PQ mode, also the same slots and salt), and a migration's opening must open the root left by its certificates; otherwise `CommitmentError` is raised.

## Post-quantum daily modules

These helpers build the off-chain commitments for the opt-in daily modules under `src/modules/` in repository release `v0.15.0`. They sign nothing, send nothing, and read no chain state. The modules themselves need their own audit and qualification.

`GlauxPqDailyModule`, `GlauxPqPolicyModule`, `GlauxClassicalPolicyModule`, `Glaux8151VouchModule` and `Glaux7579Adapter` occupy the account's `MODULE_SLOT` (one at a time) and run by `DELEGATECALL`. `FalconSessionValidator` is an ERC-7579 validator installed inside the adapter. `StarkBatchAggregator` is an external ERC-7766 aggregator. From `policy.ts`, `compute7579BootstrapPolicyHash` computes the adapter's v1 bootstrap `initPolicyHash` for an unmigrated account, including a native `n = 0` PQ birth. `compute7579Namespace` derives the active v1 namespace from the account mode, module epoch, and policy hash. `computeCompactPolicyHash` and `encodeCompactEnrollment` encode the policy of the external `CompactModule v2`. Use [`checkModuleCode`](#before-accepting-an-account-or-module) to obtain the code hash to sign for any module route. [Daily aggregation](pq-daily-aggregation.md), [STARK aggregator](pq-stark-aggregator-spec.md)

### GlauxActivation and ERC-7579 v2

SDK `0.15.0` exports these [`policy.ts`](../sdk/src/policy.ts) helpers from `@glaux-eth/sdk`. They apply to accounts in `MODE_PQ` with `ROTATED` set after `MIGRA` or with an EIP-7851 `0xef01` delegation prefix. Native `n = 0` CREATE2 clones use the v1 helpers above. See [`GlauxActivation.sol`](../src/lib/GlauxActivation.sol) and the [optional ERC-7579 adapter guidance](client-guidance.md#optional-erc-7579-adapter).

- `compute7579BootstrapOpeningV2(salt: BytesLike, inits: readonly ModuleInit[]): Hex32` derives the bootstrap opening from the salt and the hash of the ABI-encoded, ordered module installations.
- `compute7579MigratedBootstrapPolicyHash(chainId: UintLike, account: AddressLike, salt: BytesLike, inits: readonly ModuleInit[]): { opening: Hex32; policyHash: Hex32 }` returns the v2 bootstrap opening and its activation commitment. Sign `policyHash` as `initPolicyHash` in `MIGRA` or `pqSetModule` for that chain.
- `compute7579NamespaceV2(epoch: UintLike, policyHash: BytesLike, opening: BytesLike): Hex32` derives the migrated adapter's storage namespace from the module epoch, the initial policy hash stored by the account, and its opening.
- `computeModuleActivationCommitment(chainId: UintLike, account: AddressLike, opening: BytesLike): Hex32` derives the `initPolicyHash` to sign in `MIGRA` or `pqSetModule` for `GlauxPqDailyModule`, `GlauxPqPolicyModule`, or `Glaux7579Adapter`. It binds the opening to the chain ID and account address.
- `computeModuleActivationSpace(epoch: UintLike, opening: BytesLike): Hex32` derives the storage key that `GlauxActivation.space` uses for the migrated module epoch.

The `epoch` must fit in a `uint32`. The `salt`, `opening`, and `policyHash` are 32 bytes each. Derive each activation opening from a fresh 256-bit random secret unique to the account and chain. For ERC-7579 v2 bootstrap, use that secret as `salt`, even when `inits` is empty. Keep the salt and opening secret until migration is final on that chain. Then call `activate(opening)` for `GlauxPqDailyModule` or `GlauxPqPolicyModule`, or pass the same `salt` and ordered `inits` to `bootstrapModules(salt, inits)` for `Glaux7579Adapter`.

### Daily authorization

Import these named exports from `@glaux-eth/sdk`. All three modules read plain data objects with declared fields and dense arrays. Unknown keys and accessor properties raise `CodecError`.

`sdk/src/pqDaily.ts` builds the [daily authorization commitment](pq-daily-aggregation.md#2-daily-authorization-commitment). Both daily and policy operations bind `gasHash = keccak256(abi.encode(accountGasLimits, preVerificationGas, gasFees))`. Supply the two packed 32-byte words and the `uint256` pre-verification gas from the final user operation. Rebuild and sign again if any field changes.

| Export | Purpose |
| --- | --- |
| `DAILY_AUTHORIZATION_TYPE`, `DAILY_AUTHORIZATION_TYPEHASH` | EIP-712 type and hash matching `DAILY_AUTH_TYPEHASH` |
| `DAILY_AUTHORIZATION_DOMAIN_NAME`, `DAILY_AUTHORIZATION_DOMAIN_VERSION`, `DAILY_AUTHORIZATION_DOMAIN_SEPARATOR` | Domain `GlauxDailyAuthorization` / `1`. The struct binds the account and chain |
| `hashDailyCalls`, `hashDailyAssetLimits`, `hashDailyGas` | Compute `callsHash`, `limitsHash` and `gasHash` |
| `hashDailySignerSet` | Compute the separate signer root from one to four nonzero, strictly ascending key IDs |
| `encodeDailyAuthorization`, `hashDailyAuthorization` | Encode the thirteen words including the type hash and compute the EIP-712 digest. Supply `signerGeneration` and the live `policyHash` |
| `validateDailyConfig`, `encodeDailyConfig` | Check and encode the deployment configuration including `0 < maxFeeWei <= maxPeriodFeeWei` |
| `evaluateFeeCap`, `DEFAULT_MAX_FEE_USD` | Convert a dollar ceiling (default $3) into `maxFeeWei` and compare the estimated cost including L1 data fees |
| `buildDailyAuthorization` | Return `params`, commitments, `encoding`, `digest`, `callData`, `maxOperationFeeWei` and `fee`. The worst-case gas cost must fit the signed ceiling even if `allowExceededFee` permits a higher estimate |
| `encodeDailyAuthorizationQueryCalldata`, `decodeDailyAuthorizationQueryResult` | Encode the view call with `callData`, all three gas fields, and optional `paymasterAndData`, then read `digest` and `root` |

The daily payload restricts `nonce` to `uint64` and `validUntil` to a nonzero `uint40`. The signer root and deployment scheme are separate from the signed fields. Pass the final packed `paymasterAndData` to `buildDailyAuthorization` for sponsorship. The digest includes its hash and `maxOperationFeeWei` is zero. Self-funded operations use the hash of empty bytes and consume the fixed-period fee budget.

#### Daily CLI

```sh
glaux-sdk daily-auth --help
glaux-sdk daily-auth --input daily-auth.json --json
```

Pass one file or `-` for stdin, either positionally or via `--input`. Include `account`, `chainId`, `policyHash`, `moduleEpoch`, `signerGeneration`, exactly one of `signerKeyIds` or `signerSetRoot`, `nonce`, `validUntil`, `calls`, `assetLimits`, `accountGasLimits`, `preVerificationGas`, `gasFees` and `feeCap`. Include `paymasterAndData` for sponsorship. The fee object takes `ethUsd`, `executionGas`, `gasPriceGwei`, `l1DataFeeWei` and optional `maxFeeUsd`. Use decimal or `0x` strings for large unsigned integers.

Exit `0` prints the build, including `gasHash` and `maxOperationFeeWei`. Exit `1` means the estimate exceeds the ceiling. `--allow-exceeded-fee` overrides that estimate only. Invalid input, including a gas bound above the signed ceiling, exits `2`.

### Policy vault and STARK batches

**Policy vault.** `sdk/src/pqPolicy.ts` uses `hashPqPolicyGas` for the three gas fields. `buildPqPolicyOperation` takes those fields, the full `executeUserOp` calldata and optional `paymasterAndData` and returns the decoded action, operation, struct hash and digest. `hashPqPolicyOperation` takes `callDataHash`, `gasHash` and `paymasterHash` directly. `encodePqPolicyOperationDigestCalldata` queries the live digest with `nonce`, `callData`, the gas fields, optional `paymasterAndData` and `validUntil`.

- `buildPqPolicyDeployment` requires `0 < maxFeeWei <= maxPeriodFeeWei`, `delay` from `PQ_POLICY_MIN_DELAY` (3,600 seconds) to 30 days and positive `expiry` up to 30 days.
- `evaluatePqPolicyUserOpFee` computes the maximum fee for the account gas fields. Pass `period` to `checkPqPolicyOperation` to replay the eight-entry rolling 24-hour fee ring of spends, proposals and queued executions, and `emergencyPeriod` to replay the separate ring of `cancelLargeSpend`. A freeze bypasses both rings. Sponsored and zero-price operations debit neither ring. `pqPolicyFeeRingSlots` and `pqPolicyEmergencyFeeRingSlots` give the storage slots of the two rings. The check requires `queued` for cancellations and rejects unknown IDs and repeat freezes.
- `simulatePqPolicyCalls` checks installed rules for `spend`, `proposeLargeSpend` and `executeLargeSpend`. Queued calls must be allowlisted transfers. Even `approve(spender, 0)` requires an allowlisted pair on the immediate path. Supply `queue` with `callsHash`, `eta` and `expiry` for execution.

**STARK batches.** In `sdk/src/starkBatch.ts`, `buildStarkOpLeaf` commits one or two strictly ascending nonzero key IDs. `buildStarkMerkleTree` rejects duplicate operation leaves and returns `root`, `depth` and `paths` after padding the leaf level to a power of two with zero words. `hashStarkBatchHeader(header)` and `hashStarkPublicInputs({ programId, header })` match the Python codec. `starkHeaderRejection` checks the domain and time window. Any `batchSeq >= 1` and any `prevHeaderHash` are permitted. Resubmitting a registered header within its validity window returns its hash without another proof check.

`STARK_SCHEME_SLH_DSA_SHA2_128S = 1` selects SLH-DSA-SHA2-128s. `STARK_SCHEME_P2SPX_C_GL8_128S = 3` (`0x03`) selects the experimental daily scheme from [`glaux-eth/pq-stark-prover`](https://github.com/glaux-eth/pq-stark-prover). Use the deployment's immutable `SCHEME_ID` as `schemeId` when building the operation leaf and its per-operation signature, and as `expectedSchemeId` in `verifyStarkPerOp`, `starkDailyValidationData` and `buildStarkDailyUserOpSignature`. These helpers default to scheme `1`. The [Python batch codec](../scripts/tools/pq_stark_batch_codec.py) supports the same identifiers.

**Poseidon2 DEEP-FRI.** [`starkDeepFri`](../sdk/src/starkDeepFri.ts) provides `decodeDeepFriProof`, `deriveDeepFriTranscript` and `verifyDeepFri` for the experimental Poseidon2 preimage verifier. Its statement is separate from the `P2SPX-C-GL8-128s` signature scheme. [Proof format and scope](poseidon2-deep-fri.md)

`encodeStarkPerOpSignature` produces the bare ABI body. `encodeStarkUserOpSignature(envelope, signature)` prepends the account envelope. Pass `{ sigPrefixLength: 60 }` to `decodeStarkPerOpSignature` for the adapter. The [daily module's aggregate format](pq-daily-aggregation.md#aggregate-path) accepts only `0x01` and uses a separate digest.

## Custody and policy linter

[`coaLint`](../sdk/src/coaLint.ts) runs offline and rejects malformed input with `CodecError`.

- `analyzePhysicalCustody` enumerates every subset of up to 16 failure domains. `safe` is false when one domain can block recovery or expose a quorum, or when a declared incident reaches quorum or sits one domain away from it.
- `comparePhysicalCustody` checks a rotation. It reports exposed keys and shares that the new layout keeps under the same ID. Change an ID only when the secret itself was replaced.
- `lintPolicyRotation` compares two weighted policies over every coalition of up to 20 signers. It reports deadlocks, new winning coalitions and a drop in tolerated signer losses. `safe` is relative to the old policy and does not certify it.

Weights are exact up to `2^64 - 1`. Pass a `bigint` above `Number.MAX_SAFE_INTEGER`, or parse the document with `parseGovernancePolicyJson`.

### Policy gate (coaGate)

[`coaGate`](../sdk/src/coaGate.ts) models a rotation gate for small monotone policies over failure domains. It runs offline and builds calldata for the `checkSmallPolicy` and `checkSmallPolicyExact` verifier calls. Malformed input raises `CodecError`.

The opt-in [`GlauxCoa7579Validator`](../src/modules/GlauxCoA7579Validator.sol) makes these calls through `IGlauxCoaPolicyVerifier` when it is installed and when it checks a rotation. Its constructor requires an external verifier and pins that verifier's address and runtime code hash. This repository includes the validator but no verifier contract that implements the checks. The SDK exports no installation or rotation helpers for the validator. [ERC-7579 integration](erc7579-interop.md)

| Constant | Value | Bound |
| --- | --- | --- |
| `COA_MAX_DOMAINS` | 12 | Failure domains |
| `COA_MAX_NODES` | 32 | Program nodes |
| `COA_MAX_THRESHOLD_SUM` | 255 | Sum of all thresholds |
| `COA_MAX_WORK` | 1536 | Sum over threshold nodes of threshold times distinct domains |
| `COA_MAX_POLICY_BYTES` | 449 | Encoded policy |

A program is a list of nodes in which the last node gives the result and every other node must be referenced. `OP_SEAT` reads the next domain of the seat stream. `OP_AND` and `OP_OR` combine two earlier nodes. `OP_THRESHOLD` needs `k` votes from the next `m` seats. A domain in the coalition contributes one vote for each seat assigned to it.

Use the same domain indices in both policies. A comparison returns a `CoaPolicyVerdict` with `accepted`, `reasonCode` and `witnessMask`, a bit mask of domains. `COA_REASON_OK` accepts the change. `COA_REASON_SAFETY` reports a coalition that wins only under the new policy. `COA_REASON_LOSS`, used by the exact check, reports a coalition that stops winning. `COA_REASON_BLOCKING` reports fewer than `minBlocking` failed domains that block the new policy.

| Export | Purpose |
| --- | --- |
| `encodeCoaPolicy({ rosterRoot, domainCount, seats, program })` | Validate and encode a policy. `rosterRoot` must be nonzero. |
| `decodeCoaPolicy(policy, domainCount)` | Decode a policy and verify its `policyRoot` and `seatRoot`. |
| `encodeGlauxThresholdPolicy({ rosterRoot, threshold, seatDomains, domainCount })` | Encode a policy with a single threshold node. |
| `evaluateCoaPolicy(policy, domainCount)` | Return the truth table of winning coalitions, indexed by domain mask. |
| `checkSmallPolicy(domainCount, oldPolicy, newPolicy, minBlocking)` | Check for new winning coalitions, then the blocking floor. |
| `checkSmallPolicyExact(domainCount, oldPolicy, newPolicy, minBlocking)` | Check for new winning coalitions, lost ones, then the blocking floor. |
| `encodeCheckSmallPolicyCalldata(domainCount, oldPolicy, newPolicy, minBlocking, exact?)` | ABI-encode either verifier call. It checks the numeric bounds and policy lengths, not the policy contents. |

## Opt-in contracts and client checks

Use `encodeErc6538RegisterKeysCall` for registration, `encodeErc5564AnnounceCall` for announcements and `buildClearStealthMetaAddressCall` to retire a scheme with an empty registration. [Stealth key checks](#receiving-and-verifying-results)

The `0.15.0` package exports these helpers from `@glaux-eth/sdk`. The associated contracts are off by default and outside the frozen core manifest.

| Contract | Client workflow |
|---|---|
| `GlauxClassicalPolicyModule` | Use [`classicalPolicy`](../sdk/src/classicalPolicy.ts) to build a pre-`MIGRA` operation with `buildClassicalPolicyOperation`. Read the cancellation ring with `classicalPolicyEmergencyFeeRingSlots({ account, moduleEpoch, role })` for the signing role. A freeze bypasses all rings. |
| `GlauxKeystoreAnchor` | [`l1L2Keystore`](../sdk/src/l1L2Keystore.ts) encodes enrollment and checkpoint publication with `encodeKeystoreEnrollCalldata` and `encodeKeystorePublishCheckpointCalldata`. |
| `GlauxL2KeystoreAdapter` | `verifyL1KeystoreProof` checks inclusion against a supplied root. Prepare the import with `encodeKeystoreApplyL1CheckpointProofCalldata` and wait for destination L2 block finality before relying on it. [Finality requirements](l1-l2-keystore-proofs.md#5-what-proves-ethereum-finality) |
| `GlauxOpStackL1StateRootOracle`, `GlauxArbitrumL1StateRootOracle` and `GlauxArbitrumL1BlockHashPusher` | `l1L2Keystore` provides `decodeL1ExecutionHeader`, `verifyL1KeystoreProofWithHeader` and calldata builders `encodeCacheL1OriginCalldata`, `encodeCacheL1HeaderCalldata`, `encodeReceiveL1BlockHashCalldata` and `encodePushL1BlockHashCalldata`. |
| Stealth receive | [`stealth`](../sdk/src/stealth.ts) parses stealth meta-addresses, encodes ERC-6538 registration and ERC-5564 announcements, and plans ERC-8441-compatible sweeps with `planStealthReceiveSweep`. The source must have empty code. The planner distinguishes EIP-7702 delegation from retired ECDSA authority under draft EIP-7851. |
| `GlauxStarkDailyValidator` | [`starkDailyValidator`](../sdk/src/starkDailyValidator.ts) builds the signer configuration and wraps a per-operation proof with `buildStarkDailyUserOpSignature` for the adapter and `StarkBatchAggregator`. |
| `TransparentFriBatchVerifier` | `starkBatch` computes the public-input hash. The [reference prover](../scripts/stark/fri_batch_prover.py) runs in Python. Its FRI proof alone cannot verify SLH-DSA signatures. |
| `GlauxPqAccountFactsLens` | [`pqAccountFacts`](../sdk/src/pqAccountFacts.ts) encodes lens queries, decodes responses from the lens, shim or adapter and classifies core state with `classifyPqAccountFacts`. |

The `v0.15.0` release exports helpers for all three additional opt-in contracts (escrow, capability fragments, and DeFi sessions).

| Contract | Client workflow |
|---|---|
| `GlauxStagioniEscrow` | [`stagioni`](../sdk/src/stagioni.ts) computes tranche commitments with `stagioniCommitment` and encodes configuration, funding, heartbeat renewal, claim opening, veto, finalization, and revocation/reclaim calls (`encodeStagioni*Calldata`). `stagioniCommitment` rejects a zero salt and terms the escrow could never open. `encodeStagioniOpenClaimCalldata` accepts a zero salt, so an existing commitment made with one can still be opened. |
| `GlauxCapabilityFragmentAccount` *(experimental)* | [`capabilityFragments`](../sdk/src/capabilityFragments.ts) builds allowlist proofs (`buildCapabilityFragmentProof`), encodes transfers (`encodeCapabilityFragmentExecute`), frames `Calendar-SHRINCS` fast signatures (`encodeCapabilityFragmentFastSignature`) and `leanSPHINCS-160` fallback signatures (`encodeCapabilityFragmentFallbackSignature`), and encodes 2-of-3 guardian rotations (`rotationDigest`, `encodeRotateClassRoot`). The framing helper checks byte layout only: fast signers must durably reserve each leaf before signing, and the contract is for local test benches only. |
| `GlauxDefiSessionValidator` | [`defiSession`](../sdk/src/defiSession.ts) builds validator and hook init data (`buildDefiSessionModuleInits`, `encodeDefiInstallValidatorCalldata`, `encodeDefiInstallHookCalldata`), validates session configs offline (`validateDefiSessionConfig`, `validateDefiSessionPermission`), encodes session administration and guardian emergency freeze calls (`encodeDefiCreateSessionCalldata`, `encodeDefiRevokeSessionCalldata`, `encodeDefiEmergencyFreezeCalldata`, `encodeDefiUnfreezeCalldata`), and builds EIP-191 (`0x1900`) digests and 156-byte envelopes (`defiSessionDigest`, `encodeDefiSessionSignature`). See [DeFi session keys](defi-sessions.md). |

[`sponsoredSweep`](../sdk/src/sponsoredSweep.ts) provides `planSponsoredVaultSweep` and `verifySponsoredSweepReceipt`. See [destination checks](#before-signing) and [post-sweep accounting](#receiving-and-verifying-results).

The repository-only [EOA sweep example](../sdk/examples/eoa-sweep-demo.ts) uses simulated balances and receipt data. Run it from `sdk/` with `node --import tsx examples/eoa-sweep-demo.ts --dry-run`.

### Deterministic PQ seeds (pqSeed)

[`pqSeed`](../sdk/src/pqSeed.ts) derives post-quantum key generation seeds (`glaux-pq-v1`) offline from 32 bytes of backup entropy. The child derivation functions take `(prk, chainScope, accountIdx, rotationEpoch = 0)`, where `chainScope` is `0` for multichain reserve keys or an EVM chain ID. Backup guidance is in the [package README](../sdk/README.md#seeds-from-a-steel-backup).

| Export | Purpose |
| --- | --- |
| `deriveMasterPrk(root32, sourceTag, walletSalt?, options?)` | The 32-byte master PRK. `sourceTag` is `bip39` or `slip39`, and `options.bip39Passphrase` applies to `bip39`. |
| `deriveArgon2Salt(root32, sourceTag)` | A 32-byte salt for external Argon2id stretching. |
| `pqSeedHkdfExtract(salt, ikm)`, `pqSeedHkdfExpand(prk, info, length)` | RFC 5869 HKDF with HMAC-SHA-256. |
| `deriveSlhDsa128sSeed`, `deriveSlhDsa128sPkSeed` | The 48-byte SLH-DSA-SHA2-128s seed and its 16-byte public `PK.seed`. |
| `deriveMlDsa65Seed` | The 32-byte ML-DSA-65 seed. |
| `deriveLeansphincs60bSeed`, `deriveLeansphincsKeygenSeeds`, `deriveLeansphincsPkSeed` | The 60-byte leanSPHINCS-160 seed, its three 20-byte parts (`skSeed`, `skPrf`, `pkSeed`) and the public part alone. |
| `deriveLeansphincsSeed` | The 32-byte leanSPHINCS-160 master subseed. New code should use `deriveLeansphincs60bSeed`. |
| `scanAccountGap(prk, chainScope, gapLimit?, rotationEpoch?, isActive?)` | List public SLH-DSA seeds for recovery. `gapLimit` is 1 to 64 (default 16). With `isActive`, return active accounts and stop after `gapLimit` consecutive inactive ones or at 1,024 indices. `isActive` must be synchronous and return a boolean. The fourth argument also accepts `PqSeedScanAccountGapOptions` with `rotationEpoch` and `isActive`, which replaces the fifth argument. |
| `validateBackupPassphrase(passphrase)` | Throw for a passphrase below the backup policy. |
| `zeroizePqSeedBuffer(buf)`, `ephemeralPqSeedBuffer(buf, fn)` | Clear a buffer now, or after `fn` returns or its promise settles. |
| `buildPqSeedVectors()` | Known-answer vectors from fixed public inputs. |

### WebAuthn credential codecs (webauthnPqcCose)

[`webauthnPqcCose`](../sdk/src/webauthnPqcCose.ts) encodes and parses WebAuthn credential structures for ML-DSA and ES256 keys. It verifies no signature and no attestation statement.

- **CBOR (RFC 8949).** `encodeCbor` writes core deterministic order. `decodeCbor` reads one strict item and rejects trailing bytes. `decodeCborPrefix` reads one item at an offset and returns the next offset. Tags, floats and indefinite lengths are refused.
- **COSE.** `COSE_KTY_EC2` is used with `COSE_ALG_ES256` ([RFC 9053](https://www.rfc-editor.org/rfc/rfc9053.html#section-2.1)). `COSE_KTY_AKP` is used with `COSE_ALG_ML_DSA_44`, `COSE_ALG_ML_DSA_65` and `COSE_ALG_ML_DSA_87` ([RFC 9964](https://www.rfc-editor.org/rfc/rfc9964.html)).
- **Keys and curve checks.** `encodeCoseAkpPublicKey`, `encodeCoseEs256PublicKey`, `parseCosePublicKey` and `parseCosePublicKeyMap` handle COSE keys. `encodeSpkiDerMlDsa` and `decodeSpkiDerMlDsa` wrap and unwrap ML-DSA SubjectPublicKeyInfo. `p256IsOnCurve` checks a P-256 point, and `p256ScalarMultG` derives the point for a test vector scalar.
- **ES256 signatures.** `es256RawToDer` and `es256DerToRaw` convert between DER and the 64-byte `r || s` form used by EIP-7951. `es256DerToRaw` normalizes a high `s` unless `rejectHighS: true` is set.
- **Authenticator data and attestation.** `encodeAuthenticatorData`, `parseAuthenticatorData`, `encodeAttestationObject` and `parseAttestationObject` handle the credential containers. The two parsers require attested credential data unless `requireAttestedCredential: false` is set. `generateWebAuthnPqcVectors` returns deterministic test vectors.

### ENSIP-5 post-quantum discovery (ensipPqDiscovery)

[`ensipPqDiscovery`](../sdk/src/ensipPqDiscovery.ts) treats ENS records and gateway answers as untrusted hints. Use them only after `verifyAgainstOnchainState` has checked them against account state that the caller read from an independent source. The module makes no network request.

`ENSIP_PQ_SUPPORTED_SCHEMES` lists the accepted `pq.scheme` values and their `pq.root` lengths: `slh-dsa-sha2-128s:v1` (32 bytes), `erc8569-quorum:0xcf61b5e4` (32 bytes) and `leansphincs-160:v1` (40 bytes). `SCHEME_DOWNGRADE` is raised when the lowercased scheme name equals an entry of `ENSIP_PQ_CLASSICAL_DOWNGRADE_PREFIXES` or starts with one followed by `:` or `-`.

| Export | Purpose |
| --- | --- |
| `parseEnsip5Records` | Validate the `pq.scheme`, `pq.root`, `pq.recovery` and `pq.ccip_blob` text records. Guardian lists are refused. |
| `validateCcipGatewayUrl` | Accept only an opaque HTTPS endpoint. Call it before fetching a blob. |
| `buildEnsipPqAad` | Bind an envelope to a chain ID, account, PQ root and ENS node. |
| `sealEnsipPqEnvelope`, `openEnsipPqEnvelope` | Encrypt-then-MAC with a 32-byte shared key. Never reuse a nonce under one key. |
| `sealCcipSingleBlob`, `verifyCcipReadResponse` | Seal one CCIP-Read blob, then authenticate a gateway answer with `blobCount: 1` and check its bound fields. Supply `expectations.now` in Unix seconds for an expiring blob. |
| `verifyAgainstOnchainState` | Reject records that disagree with on-chain state. Account values in the result come from that state. Supply `options.ccipEnvelopeKey` when the records reference a blob, and `options.now` in Unix seconds when it expires. |
| `buildEnsipPqVectors` | Deterministic parity vectors from fixed public inputs. |

## Multi-testnet example

[sdk/examples/multi-testnet-demo.ts](../sdk/examples/multi-testnet-demo.ts) runs from `sdk/` with `node --import tsx examples/multi-testnet-demo.ts`. By default it is fully offline and read-only:

1. It loads `TESTNET_CANDIDATE_K1_MANIFEST` with an explicit non-canonical opt-in and prints the six contracts, the init hash, and the networks the manifest records. The offline steps simulate providers on all four recorded testnets.
2. It creates three throwaway keys from fresh random bytes (raw P-256, raw secp256k1, software WebAuthn). The keys are never printed or stored. It builds a 2-of-3 birth with proofs of possession and derives the counterfactual address, which is identical on `421614`, `84532`, `11155111`, and `11155420`. It round-trips the `BirthSegment` through the codec and builds the ERC-4337 `initCode`.
3. For each network, it signs a fixed message hash with two keys, wraps it as ERC-6492, decodes the wrapper, entry calldata, and inner signature, and verifies it locally against a simulated provider. It then shows that the signature for one network is refused on another.
4. It prints an EOA sweep plan without a provider, and it prints `wallet_getCapabilities` from an adapter whose senders always refuse. The adapter uses the candidate manifest with simulated providers.

Setting `GLAUX_RPC_421614`, `GLAUX_RPC_84532`, `GLAUX_RPC_11155111`, or `GLAUX_RPC_11155420` (or `GLAUX_TESTNET_RPCS="421614=https://…,84532=https://…"`, where a per-network variable wins) adds read-only checks for the recorded networks. The checks confirm the endpoint's chain id, compare the runtime code hash of every manifest contract with its pin, run the sweep planner's on-chain clone inspection, check the live entry contract's deployed code, chain id, and block timestamp over RPC before running the local ERC-6492 cryptographic check (`{ initHash, entry }`), and query `wallet_getCapabilities` through live providers. The example uses throwaway keys and sends no transactions. Endpoint URLs are never echoed, only their host. A failed live check sets a non-zero exit code.

## ERC-7579 multichain PQ demo

The multichain PQ demo uses `local-zero-fee` by default. In live mode, pass `--fee-profile bundler-realistic` or set `GLAUX_DEMO_FEE_PROFILE=bundler-realistic` to exercise paid session execution on the demo's disposable nodes. The CLI flag takes precedence over the environment variable. [Demo source](../sdk/examples/multichain-pq-7579-demo.ts)

The paid profile reads the latest block's base fee and uses a 1 gwei priority fee by default. Set `GLAUX_DEMO_BASE_FEE_PER_GAS` or `GLAUX_DEMO_MAX_PRIORITY_FEE_PER_GAS` to override either input in decimal wei. The fee cap is twice the base fee plus the priority fee. The pre-verification estimate uses 21,000 gas, the zero and nonzero byte costs of serialized `handleOps` calldata with a full-size Falcon signature placeholder, and a 29,000-gas margin.

The demo budgets 1,300,000 gas for Falcon validation and adds 100,000 gas of headroom. It reports `non-standard-high-verification-gas` because ERC-7562 requires a limit below 500,000 gas after allowing at least 4,000 gas of validation slack. The reported class covers these verification-gas limits. The demo submits directly to EntryPoint. [ERC-7562 limits](https://eips.ethereum.org/EIPS/eip-7562#limitations)

Before signing, the demo checks the account's balance for the transfer and funds any EntryPoint deposit shortfall using the demo relayer. After inclusion it checks that the deposit decreased by the positive `UserOperationEvent.actualGasCost`. The session report includes the gas limits, fee caps, required prefund, actual charge, and, for the paid profile, the deposit before and after inclusion. Fees, prefund, charge, and deposits are decimal wei strings.

## Continuous integration

The `sdk` job in `.github/workflows/ci.yml` uses Node.js 22, runs SDK commands from `sdk/`, and keys the npm cache on `sdk/package-lock.json`.

1. It creates `.venv` at the repository root from `scripts/requirements.lock` with `--require-hashes`, as the Python jobs do, and checks that `cryptography`, `eth_abi`, `eth_keys`, and `eth_utils` import.
2. `npm ci --ignore-scripts`, then `npm run typecheck`, which runs `tsc` on the library and on the library plus tests.
3. It type-checks both multi-testnet examples with the SDK compiler settings and Node.js types.
4. `npm run build` produces the ESM, CommonJS, and declaration outputs.
5. `npm test` runs `node --import tsx --test test/*.test.ts`. The suite covers the codecs against `test/vectors/codec/`, constants and deployment parity against the Solidity sources and the candidate manifest, the built ESM and CommonJS exports, signers and SLH-DSA vectors, ERC-4337, ERC-1271, ERC-6492, the journal, EIP-5792, `GlauxPqPolicyModule` and `StarkBatchAggregator` codecs and both scheme IDs, Poseidon2 DEEP-FRI proof parity, `GlauxDefiSessionValidator` / `defiSession` parity, and recovery (descriptors, chain reconstruction, and discovery). `sdk/test/cross-language.test.ts` compares TypeScript encodings with the Python oracle, recovery and STARK batch codecs and checks both EIP-712 type hashes against the Solidity sources. It finds the interpreter through `GLAUX_PYTHON`, which the job points at `.venv`. A missing Python dependency fails the test.
6. It runs both multi-testnet examples offline with simulated providers.
7. It uses `npm pack --offline` to rebuild and pack the SDK, checks the tarball contents, and exercises the CLI and the ESM and CommonJS exports from an external consumer directory.

The aggregate `checks` job requires the `sdk` job to pass.

## Development

Use Node.js 20 or later and install the locked Python dependencies as described in [BUILDING.md](../BUILDING.md).

```bash
cd sdk
npm ci --ignore-scripts
npm run typecheck
npm run build
GLAUX_PYTHON=../.venv/bin/python npm test
node --import tsx examples/multi-testnet-demo.ts
node --import tsx examples/multichain-pq-7579-demo.ts --offline
```

The package README is [sdk/README.md](../sdk/README.md). Contract-level behavior is specified in the [specification](spec/README.md), and the client obligations the SDK supports are in [client guidance](client-guidance.md).
