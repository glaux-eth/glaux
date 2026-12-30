<!-- SPDX-License-Identifier: MIT -->

# `@glaux-eth/sdk`

> **Project status:** see [glaux `v0.14.0` Status](https://github.com/glaux-eth/glaux#status). The embedded `TESTNET_CANDIDATE_K1_MANIFEST` records four Sepolia deployments of the Glaux `v0.6.0` (k1) testnet core (`canonical: false`). Pass `{ allowNonCanonical: true }` to `loadDeploymentManifest`.

TypeScript client SDK for [glaux](https://github.com/glaux-eth/glaux), an EVM smart account with two account models: a hybrid 2-of-3 / 2-of-4 classical account with a dormant post-quantum reserve until MIGRA, and a native post-quantum account (`n = 0`) controlled only by two to four SLH-DSA reserve keys from birth. The SDK computes everything a wallet needs off chain: the account address, the signing digests, the compact calldata and the ERC-4337, ERC-1271, ERC-6492 and EIP-5792 wire formats. It holds no keys of its own and sends nothing without a provider and a sender.

The full technical reference is in [docs/sdk.md](https://github.com/glaux-eth/glaux/blob/main/docs/sdk.md).

## Installation

On npm, the `latest` tag for `@glaux-eth/sdk` points to `0.12.0`.

```bash
npm install @glaux-eth/sdk@0.12.0
```

Build the SDK from the `v0.14.0` tag while npm publication of `0.14.0` is pending.

```bash
git clone --branch v0.14.0 --depth 1 https://github.com/glaux-eth/glaux.git
cd glaux/sdk
npm ci --ignore-scripts
npm run build
```

This MIT-licensed package is prepared at version `0.14.0` in this repository. npm currently serves `0.12.0` under `latest` and `alpha` until `0.14.0` is published. For `0.14.0` APIs, build from source as described in [Development](#development). Pin an exact version in production builds. The standalone Solidity SLH-DSA verifier is a separate package:

```bash
npm install @glaux-eth/slh-dsa-verifier
```

Node.js 20 or later. The package is dual ESM + CommonJS with TypeScript declarations, has no side effects on import, and depends only on `@noble/hashes` and `@noble/curves`.

| Entry point | Contents |
| --- | --- |
| `@glaux-eth/sdk` | Everything listed under [Capabilities](#capabilities), with no filesystem import. |
| `@glaux-eth/sdk/viem` | A viem-compatible smart account and a `fetch` bundler client. viem is not a dependency. |
| `@glaux-eth/sdk/node` | `FileJournalStore`, `FileEip5792Store`, and `FileCapsuleStore`, three durable stores for Node.js. |

SDK version `0.14.0` includes `@glaux-eth/sdk/viem`, `FileEip5792Store`, `FileCapsuleStore`, EIP-8141 helpers, `coaLint`, `coaGate`, `stagioni`, `capabilityFragments`, `defiSession`, `pqSeed`, `webauthnPqcCose`, `ensipPqDiscovery`, log-free recovery capsules, and the offline [`pq-recovery` CLI](#post-quantum-recovery-cli). See [Development](#development) for checks and tests.

## Quickstart

This offline software-signing demonstration uses `WebAuthnP256Signer` with a local P-256 key. For browser passkeys use `BrowserWebAuthnSigner` with `navigator.credentials.get`.

Derive the counterfactual address of a fresh 2-of-3 account offline. The example uses `TESTNET_CANDIDATE_K1_MANIFEST` (`v0.6.0`), whose implementation is `0x91cc8b13a3860f6b35ddb2e6860825e833b0dc06` and whose entry contract is `0x1338667649bbfb818ee6d9f938cf34c3f722b79f`. Both `V060_CANDIDATE_INIT_HASH` and `deploymentInitHash(manifest)` give `0xbd6395082d01ccc117201e039861fec195ca8abc740682d61df84285839a6ce6` for it. `TESTNET_CANDIDATE_K2_MANIFEST` and `CANDIDATE_INIT_HASH` describe the current `v0.15.0` candidate, which has no recorded deployment.

```ts
import {
  P256RawSigner,
  Secp256k1RawSigner,
  TESTNET_CANDIDATE_K1_MANIFEST,
  WebAuthnP256Signer,
  ZERO_WORD,
  birthDigest,
  buildGlauxInitCode,
  create2Address,
  deploymentInitHash,
  hashOpeningCommitment,
  loadDeploymentManifest,
} from "@glaux-eth/sdk";

// Testing only: the candidate is not canonical, so loading it requires an explicit opt-in.
const manifest = loadDeploymentManifest(TESTNET_CANDIDATE_K1_MANIFEST, { allowNonCanonical: true });

// Supply test keys here. Use independent device-backed keys in a wallet.
const signers = [new P256RawSigner(p256Key), new Secp256k1RawSigner(secpKey), new WebAuthnP256Signer(passkeyKey)];

const opening = {
  n: 3,
  slotHashes: signers.map((signer) => signer.slotHash),
  pqEpoch: 0,
  keyIds: [ZERO_WORD, ZERO_WORD, ZERO_WORD, ZERO_WORD], // no post-quantum fingerprint in this example
  salt: ZERO_WORD,
};
const c = hashOpeningCommitment(opening);
const account = create2Address(c, deploymentInitHash(manifest));

// Every key proves possession for this address before the address is shown to anyone.
const curveProofs = await Promise.all(
  signers.map(async (signer, index) => ({
    key: { kind: signer.kind, key: signer.key },
    sig: await signer.signDigest(birthDigest(account, c, index, signer.slotHash)),
  })),
);
const birth = { opening, curveProofs, pqProofs: [] };

// ERC-4337 initCode for the first user operation: entry || c || birthLen || BirthSegment.
const initCode = buildGlauxInitCode(manifest.addresses.Entry, birth, account);
```

With CommonJS, use `const { loadDeploymentManifest } = require("@glaux-eth/sdk");`.

From the repository’s `sdk/` directory, install the development dependencies and build the package to run the multichain demo. The demo uses simulated providers for the four recorded networks to exercise ERC-6492 signatures, codecs, sweep planning and EIP-5792 capabilities offline. [Demo source](https://github.com/glaux-eth/glaux/blob/main/sdk/examples/multi-testnet-demo.ts)

```bash
npm ci --ignore-scripts
npm run build
node --import tsx examples/multi-testnet-demo.ts
```

## Capabilities

| Area | What the SDK provides |
| --- | --- |
| Commitments and addresses | Configuration commitments (`hashOpeningCommitment`, `commitC`, `commitX`), native PQ birth commitments and addresses (`computePqBirthCommitment`, `predictPqBirthAddress`), EIP-1167 clone code and `initHash`, `create2Address`, `STATE_SLOT` decoding (`decodeStateWord`). |
| Address verification | `verifyAddressClaim` derives the address offline from an address claim, Recovery Descriptor, or `BirthSegment`. `VERIFIED` requires all birth proofs, an independent deployment pin, and independent expectations for every key and any nonzero initial module triple. Missing checks yield `PARTIAL_VERIFIED`. Both certificates cover birth only. The CLI command is `glaux-sdk verify-address`. |
| Account constants | `COMPACT_SELECTORS` includes all 11 compact selectors, and `ABI_SELECTORS` includes all 13 account ABI selectors. The SDK also exports the PQ reserve interface ID, the upgrade layout identifier, the preserved scheme slots and the `Upgraded` event topic. |
| Deployment manifests | `loadDeploymentManifest` checks CREATE2 addresses, pins and recorded init hashes. Omitted or empty chain records load as `chains: {}`. |
| Signing digests | Vote digests for key kinds 1 to 3, readable EIP-712 typed data for kind 4, and the creation-proof, configuration, spend, user-operation, message and post-quantum digests, including `upgradeDigest` and `upgradeDigestFor`. |
| Binary codecs | Strict readers and writers with exact end-of-input checks for compact calldata, `GlauxEntry`, ERC-4337 and ERC-1271 signatures, and lagging-network transport rebuilding. |
| Signers | Raw P-256, WebAuthn P-256 (software and browser), raw secp256k1, readable EIP-712 secp256k1 (local or through an EIP-1193 wallet), and SLH-DSA-SHA2-128s with a persisted signature counter. |
| ERC-4337 | EntryPoint v0.7 `PackedUserOperation` packing, `userOpHash`, account `initCode`, signing, and AA10 ("sender already constructed") recovery. `userOpHashV08` and `userOpHashForVersion` also compute the EntryPoint v0.8 and v0.9 `userOpHash` for off-chain tooling; the account itself validates against EntryPoint v0.7. |
| ERC-1271 and ERC-6492 | Runtime message signatures (`signErc1271Message`, `verifyErc1271Onchain`) and counterfactual signatures for accounts not yet deployed (`buildGlauxErc6492Signature`, `verifyErc6492Offchain`). |
| EIP-5792 | `GlauxEip5792Adapter` serves `wallet_getCapabilities`, `wallet_sendCalls` and `wallet_getCallsStatus` over a native lane and an ERC-4337 lane. It never signs: your callbacks do. |
| EIP-8141 (`eip8141`) | `verifyEip8141FrameReceipt` and `parseFrameStatus` verify draft EIP-8141 Type 6 per-frame receipts fail-closed; `classifyEip8141Pr13003DefaultAccountCall`, `encodeEip8141Pr13003SetDelegateData`, `encodeEip8141Pr13003VerifyData`, `decodeEip8141Pr13003VerifyData`, `deriveEip8141Pr13003KeystoreRowSlot`, `decodeEip8141Pr13003KeystoreRow`, and `verifyEip8141Pr13003Handover` support Keystore-backed `DEFAULT_ACCOUNT` helpers. |
| Migration from an EOA | `planEoaSweep` plans ERC-20, ERC-721, ERC-1155 and native transfers to a Glaux clone and flags an existing EIP-7702 delegation on the source EOA. |
| Safety rails | Per-call gas budgets (`estimateSignedCallGas`, and `callGasThreshold(minCallGas, { newAccount })`, which takes `CALL_OVERHEAD_NEW_ACCOUNT` in place of `CALL_OVERHEAD` for a value transfer to an account with no balance and no code) and a write-before-sign anti-equivocation journal (`guardBeforeSign`). |
| Recovery | Recovery Descriptors (`parseRecoveryDescriptor`, `serializeRecoveryDescriptor`, `validateRecoveryDescriptor`, `mergeRecoveryDescriptors`) whose reserve changes (`PqChangeRecord`) carry their signed `certificate`, checked on replay (`parseChangeCertificate`, `encodePqCertificate`, `decodePqCertificate`), strict account event decoders, history reconstruction from the chain at one pinned block (`reconstructChainState`, `reconstructWithDescriptor`), and authenticated account discovery (`discoverAccountsByTopic0`, `discoverAccountsBySlotHash`, `discoverAccount`). |
| Recovery capsules (`recovery/capsule`) | A `GLXC` binary frame with a Recovery Descriptor and a hash chain over its history. `buildRecoveryCapsule`, `verifyRecoveryCapsuleOffline` and `verifyRecoveryCapsuleLive` build and check it. `RecoveryCapsuleGuard` refuses a capsule that does not extend the accepted history, with `StaleCapsuleError` or, for a conflicting one, `EquivocationError`. See [durable recovery capsule heads](#durable-recovery-capsule-heads). |
| Encrypted recovery | `verifyEip4444Completeness` checks signed history offline. `encryptRecoveryBackup` and `decryptRecoveryBackup` protect a descriptor with AES-256-GCM using a raw key or passphrase. |
| Multichain catch-up | `planMultichainFanout` derives ordered initialization, configuration, certificate, migration and upgrade calldata for each reported copy. Supply `eagerMigra`, `migraCalldata`, `upgradeCalldata` and `now` as described in [multichain catch-up](https://github.com/glaux-eth/glaux/blob/main/docs/sdk.md#multichain-catch-up). Supply `MultichainCopyStatus.commitmentHigh` to detect different classical histories even when counters and `currentRoot` match. Divergent copies receive a reason and an empty action list. |
| Passkey independence | `auditPasskeyRpIds` groups slots sharing a relying-party hash from a hostname or WebAuthn authenticator data. `assertNoCorrelatedRpIds` enforces the result. |
| WebAuthn credential codecs (`webauthnPqcCose`) | `parseAttestationObject` and `parseAuthenticatorData` extract RFC 9964 ML-DSA-44/65/87 and ES256 public keys with strict CBOR, COSE and backup flag checks. `encodeSpkiDerMlDsa` wraps ML-DSA keys for RFC 9881 verification tools. `es256DerToRaw` produces EIP-7951 `r\|\|s` bytes, normalizes high `s` by default, and accepts `{ rejectHighS: true }` for a strict low-`s` policy. Failures throw `CborError` or `WebAuthnError`, both outside `GlauxError`. `parseAttestationObject` and `parseAuthenticatorData` take `{ requireAttestedCredential?: boolean }`, `true` by default. |
| Independent clear signing | `inspectAccountCalldata` displays operation details, amounts, spenders and risks. `verifyClearSigningIntent` compares the selector and digest against independent expectations using the signing context supplied by the caller. |
| Post-quantum daily modules | `encodeDailyAuthorization` encodes the EIP-712 struct and `hashDailyAuthorization` computes the digest used by `GlauxPqDailyModule`. `buildDailyAuthorization` takes the packed gas fields and returns both, along with `gasHash` and execution calldata. `hashDailyCalls`, `hashDailyAssetLimits` and `hashDailySignerSet` produce its commitments, and `evaluateFeeCap` applies the wallet fee ceiling. The CLI command is `glaux-sdk daily-auth`. The `pqPolicy` module builds `GlauxPqPolicyModule` inputs, and the `starkBatch` module reproduces `StarkBatchAggregator` commitments and signature framing. The daily and policy modules, `Glaux8151VouchModule` and `Glaux7579Adapter` occupy the account's `MODULE_SLOT` one at a time. `FalconSessionValidator` is an ERC-7579 validator inside the adapter, and `StarkBatchAggregator` is an external ERC-7766 aggregator. For an unmigrated account, `compute7579BootstrapPolicyHash` supplies the v1 adapter policy hash. Use `checkModuleCode` for the module code hash. |
| Migrated module activation | [GlauxActivation and ERC-7579 v2 helpers](#glauxactivation-and-erc-7579-v2) derive the signed policy commitment, module storage key and adapter namespace for a migrated account. |
| Classical policy (`classicalPolicy`) | `buildClassicalPolicyOperation` builds a pre-MIGRA `GlauxClassicalPolicyModule` operation, and `checkClassicalPolicyOperation` replays the module's `validateUserOp` checks off chain. Use the signing role's cancellation ring for emergency fees. A freeze bypasses all rolling fee rings. |
| L1 and L2 keystore (`l1L2Keystore`) | `encodeKeystoreEnrollCalldata` and `encodeKeystorePublishCheckpointCalldata` build `GlauxKeystoreAnchor` calls. `verifyL1KeystoreProof` checks account and storage inclusion against a supplied root before `encodeKeystoreApplyL1CheckpointProofCalldata` prepares the `GlauxL2KeystoreAdapter` call. The toolkit also decodes L1 headers with `decodeL1ExecutionHeader`, checks header-based proofs with `verifyL1KeystoreProofWithHeader` and encodes oracle calls with `encodeCacheL1OriginCalldata`, `encodeCacheL1HeaderCalldata`, `encodeReceiveL1BlockHashCalldata` and `encodePushL1BlockHashCalldata`. Wait for [destination L2 finality](https://github.com/glaux-eth/glaux/blob/main/docs/l1-l2-keystore-proofs.md#5-what-proves-ethereum-finality) before relying on an import. |
| Stealth receive (`stealth`) | `parseStealthMetaAddress`, ERC-6538 registration and ERC-5564 announcement builders, ERC-8441-compatible `planStealthReceiveSweep`, and `buildClearStealthMetaAddressCall` to retire a registration. Scheme 3 parsing and registration validate the encoded ML-KEM-768 coefficients. |
| STARK daily validator (`starkDailyValidator`) | Builds the `GlauxStarkDailyValidator` signer configuration and wraps a per-operation proof with `buildStarkDailyUserOpSignature` for the adapter and `StarkBatchAggregator`. |
| PQ account facts (`pqAccountFacts`) | Encodes `GlauxPqAccountFactsLens` queries, decodes replies from the lens, shim or adapter, and classifies core state with `classifyPqAccountFacts`. |
| Preflight guards (`preflightGuards`) | `checkAddressPoisoning` flags lookalike destinations, `checkSafeDestination` refuses destinations that cannot spend what they receive, `verifyEip7702DelegatePin` pins the code hash of an EIP-7702 delegate, and `verifyPostSweepState` checks the state after a sweep. |
| Sponsored sweep (`sponsoredSweep`) | `planSponsoredVaultSweep` plans a sponsored ERC-4337 sweep from a source account into a Glaux account without signing or contacting a provider, and `verifySponsoredSweepReceipt` checks its receipt. |
| Custody and policy linter (`coaLint`) | `analyzePhysicalCustody`, `comparePhysicalCustody`, `lintPolicyRotation`, `parsePhysicalCustodyJson`, and `parseGovernancePolicyJson` audit physical failure domains, rotations, and weighted policy changes offline. |
| Policy gate (`coaGate`) | `encodeCoaPolicy` encodes a policy over failure domains. `checkSmallPolicy` and `checkSmallPolicyExact` compare policies offline, and `encodeCheckSmallPolicyCalldata` builds the verifier calldata. This repository includes no contract that implements those calls. |
| Succession escrow (`stagioni`) | `stagioniCommitment` and `encodeStagioni*Calldata` helpers build commitments and calls for the opt-in `GlauxStagioniEscrow` ETH and ERC-20 inheritance escrow. |
| Capability fragments (`capabilityFragments`) | `buildCapabilityFragmentProof`, `encodeCapabilityFragmentExecute`, fast/fallback signature encoders, `encodeRotateClassRoot`, and `rotationDigest` support the experimental opt-in `GlauxCapabilityFragmentAccount`. Fast signers must durably reserve each leaf before signing. |
| DeFi sessions (`defiSession`) | `buildDefiSessionModuleInits` prepares the validator and hook for bootstrap. The `encodeDefi*Calldata` helpers prepare installation, session administration and read calls. `validateDefiSessionConfig` checks session configuration offline. |
| Deterministic PQ seeds (`pqSeed`) | `deriveMasterPrk` turns the 256-bit entropy of a 24-word BIP-39 or 33-word SLIP-0039 backup into a master key. `deriveSlhDsa128sSeed`, `deriveMlDsa65Seed` and `deriveLeansphincs60bSeed` derive key generation seeds from it, and `scanAccountGap` lists public seeds for recovery. See [seeds from a steel backup](#seeds-from-a-steel-backup). |
| Post-quantum ENS discovery (`ensipPqDiscovery`) | `parseEnsip5Records` validates the ENSIP-5 `pq.scheme`, `pq.root`, `pq.recovery` and `pq.ccip_blob` text records. It refuses classical schemes and guardian lists. `sealCcipSingleBlob` and `verifyCcipReadResponse` handle one encrypted CCIP-Read blob bound to the chain, account, PQ root and ENS node. Responses must supply `blobCount: 1`. Refusals throw `EnsipPqDiscoveryError` or its subclasses `EnsipPqGuardianTopologyLeakError`, `EnsipPqEnvelopeAuthError` and `EnsipPqOnChainMismatchError`. |

For session signing, read `validatorContext(validator)` through the account and
use `defiInstallationSlot` and `decodeDefiInstallationWord` to read the
validator's installation record at the same block. Compare the stored validator
generation with the value from `validatorContext`, and check that both module
types are live and the installation is unfrozen. Compute `defiSessionDigest`
locally for a UserOperation with nonce key zero. Sign the raw digest and pass
the compact `r` and `vs` to `encodeDefiSessionSignature`.
A permission authorizes every argument of the target selector. The wei caps
cover ETH value and self-funded fees. Token amounts follow the target contract's
own rules.

For ENS discovery, call `validateCcipGatewayUrl` before requesting a blob. Treat ENS records and gateway answers as
untrusted hints. Call `verifyAgainstOnchainState` with independently read account state, including ENS expiry and
the pinned owner when available. Validation errors are instances of `EnsipPqDiscoveryError` and have a stable `code`.

### GlauxActivation and ERC-7579 v2

The `v0.14.0` tag includes the v1 adapter helpers. The unreleased SDK source for `v0.15.0` exports the following helpers from `@glaux-eth/sdk` for migrated accounts. Native `n = 0` CREATE2 clones use the v1 helpers.

- `computeModuleActivationCommitment(chainId: UintLike, account: AddressLike, opening: BytesLike): Hex32` derives the `initPolicyHash` to sign in `MIGRA` or `pqSetModule`. The commitment binds the opening to the chain ID and account address.
- `computeModuleActivationSpace(epoch: UintLike, opening: BytesLike): Hex32` derives the storage key that `GlauxActivation.space` uses for the migrated module epoch.
- `compute7579BootstrapOpeningV2(salt: BytesLike, inits: readonly ModuleInit[]): Hex32` derives the bootstrap opening from the salt and the hash of the ABI-encoded, ordered module installations.
- `compute7579MigratedBootstrapPolicyHash(chainId: UintLike, account: AddressLike, salt: BytesLike, inits: readonly ModuleInit[]): { opening: Hex32; policyHash: Hex32 }` returns the v2 bootstrap opening and its activation commitment. Sign `policyHash` as `initPolicyHash` in `MIGRA` or `pqSetModule` for that chain.
- `compute7579NamespaceV2(epoch: UintLike, policyHash: BytesLike, opening: BytesLike): Hex32` derives the migrated adapter's storage namespace from the module epoch, the initial policy hash stored by the account and its opening.

The `epoch` must fit in a `uint32`. The `salt`, `opening` and `policyHash` are 32 bytes each. Derive each activation opening from a fresh 256-bit random secret unique to the account and chain. For ERC-7579 v2 bootstrap, use that secret as `salt`, including when `inits` is empty. Keep the salt and opening secret until migration is final on that chain. Then pass the same `salt` and ordered `inits` to `bootstrapModules(salt, inits)` for the adapter. See the [technical reference](https://github.com/glaux-eth/glaux/blob/main/docs/sdk.md#glauxactivation-and-erc-7579-v2) for the other modules.

## Personal vault

`GlauxVault` manages one birth at a time. Supply a trusted deployment manifest, an EIP-1193 wallet, and a durable descriptor store. For a read-only endpoint, replace `provider` with `rpc`, an explicit `account` and its kind 4 `signer`. Only the wallet path checks the first live `eth_accounts` entry. Both paths check the network.

```ts
import { GlauxVault } from "@glaux-eth/sdk";

const vault = await GlauxVault.connect({ provider, chainId, manifest, persistence, journal });
const prepared = await vault.prepare({
  mode: "classical", seats: [vault.signer, second, third],
  pqSigners: [reserveA, reserveB], requirePqAuthority: true,
});
await vault.verify(prepared);
await vault.persist(prepared);
const plan = await vault.planSweep({ erc20Transfers, native: { maxFeePerGasWei } });
// Review the destination, source warnings, fee cap and unsigned transactions.
await vault.confirmSweep(plan);
```

The candidate manifest requires explicit `allowNonCanonical: true` for local tests. Verification checks the signed birth, CREATE2 address and any existing clone runtime. It does not qualify a network or establish current control of an already anchored account.

- `prepare` requests possession proofs from all signers. A classical birth uses three or four independent seats including the wallet. Two to four distinct SLH-DSA signers give `pq-reserve`, dormant until migration. Omitting them gives `classical-only` unless `requirePqAuthority` is true. A single fingerprint is always refused.
- For `pq-active`, use `{ mode: "pq", sourceAccount: vault.walletAddress, pqSigners: [a, b] }`. This creates a native PQ birth with no initial module. The historical `0.4.0` and `0.5.0` implementations require classical seats and cannot initialize a native PQ birth. The wallet funds it and has no signing seat. Status describes birth only.
- Implement `persistence.save(address, text)` and `load(address)` with durable storage such as IndexedDB. Resolve writes only after commit. Return the exact stored text, or `undefined` or `null` on a miss. Keep a separate backup. The optional signing journal defaults to memory. Inject a shared durable `JournalStore` such as Node's `FileJournalStore` for conflict detection across restarts.
- Sweep planning reserves the sum of RPC gas estimates times the supplied fee cap plus `native.extraReserveWei` (default `0n`). On rollups such as OP Stack, pass an L1 data-fee buffer via `extraReserveWei`. For example, sum `GasPriceOracle.getL1Fee` estimates for every transaction and add headroom. `resume` keeps the full buffer while the native transfer is pending. Sign transaction `i` with `gas` set to `plan.gasLimits[i]` and `maxFeePerGas` at or below `plan.maxFeePerGasWei`. A wallet that pads the limit or raises the fee makes the final transfer fail. Confirm immediately before execution. Confirmation checks the source, clone, active or pending module and remaining token contracts at a fresh pinned block and rejects a live estimate above a planned limit. State and fees can still change before inclusion. A failed confirmation invalidates the plan. The facade never sends or signs sweep transactions.
- `await vault.planFanout({ targets, descriptor })` checks signed history against the same birth and journal. It plans initialization, configuration updates and PQ certificates. Call `planMultichainFanout` directly for opt-in migration and upgrade planning. Supply fresh target observations including `commitmentHigh` when available. For unanchored copies, verify non-empty `GlauxEntry` code on the target chain before sending the initialization there. Confirm the expected `Configured`, `KeyChanged` and `PqChanged` logs or read `state()` and `pqRoot()` before advancing. Receipt status alone is insufficient.
- Record each `plan.stepIds[i]` only after confirming the corresponding transaction or entire target chain succeeded. Call `vault.resume({ plan, completed })` with those IDs, then confirm the remaining sweep before signing. After reconnecting, call `await vault.restore(address)` with an independently retained address and rebuild from the original inputs. Pass `completed` to `planSweep` to skip settled transfers before estimating gas. Keep receipts scoped to one migration and reconcile pending or reorganized transactions independently.

## Sweeping an EOA

Check `EoaSweepPlan.source` before signing. With a provider, `onchainChecked` is `true` and the planner reports either `{ kind: "eoa", warnings: [] }` for empty code or `{ kind: "eip7702", delegate, warnings: ["DELEGATED_SOURCE"] }` for an exact EIP-7702 designator with a nonzero delegate. The planner still refuses delegated destination clones, token contracts and clone modules. Without a provider, `source` is `{ kind: "unchecked", warnings: [] }` and `onchainChecked` is `false`.

**The delegation stays active after the sweep.** It can authorize other asset movements until revoked. The plan contains only the requested transfers and adds no delegate calls, authorization lists or revocations.

## Core upgrades

`upgradeDigest(account, target, codeHash, epoch, expiry, pqRoot)` produces the chain-independent digest signed by the PQ reserve. `upgradeDigestFor` takes the same arguments. The digest includes the account address and uses the zero word for `curveConfig`.

`encodeUpgradeCalldata` and `decodeUpgradeCalldata` handle both forms of `SEL_UPGRADE`.

- Tag `0` carries a uint32 epoch, uint40 expiry, target address, runtime code hash, PQ opening and PQ signature pair. The complete calldata is 15,976 bytes.
- Tag `1` carries nonempty, opaque calldata for the preserved PQ scheme. The account rejects inner selectors reserved for compact operations or its ABI.

Pass `currentEpoch` and `currentPqRoot` from the account to `verifyClearSigningIntent`. The activation summary includes the full root, target, code hash, PQ seats, epoch, expiry and cross-chain scope. Signing accepts only `currentEpoch < n <= currentEpoch + 65536`. Without `currentEpoch` or `currentPqRoot` the summary lists the value under `missingContext` and returns no digest. For a scheme call, supply `expectedSchemePayload` to compare the exact inner bytes.

Reserve an `upgrade` journal record with `account`, `n`, `currentEpoch`, `target`, `codeHash`, `validUntil` and `pqRoot` before signing. The journal refuses an upgrade record without `currentEpoch`. A durable store atomically allocates a new release at one above the greater of the current chain epoch and its highest reservation. Only the highest reservation can renew its expiry, with the same account, target, code hash and PQ root. For a new release or renewal, return `status: "reserved"`, the new `highestUpgradeEpoch`, and `previousUpgrade` from that same transaction. Use `null` for the first reservation, otherwise return the previous maximum’s `{ n, validUntil, payloadHash }`. Exact retries return `status: "existing"` and the current maximum.

Recovery exposes `moduleAddress` and `moduleEpoch` for the active core after upgrade. The separate `schemeAddress`, `schemeEpoch` and `schemeCodeHash` come from the preserved storage slots. Use `TESTNET_CANDIDATE_MANIFESTS["0.4.0"]` for the historical deployment records.

The EIP-5792 adapter checks the clone at a pinned block on discovery and submission. Supply `qualifiedCoreHash` in the account lookup for a replacement core known to implement the adapter’s atomic batch and ERC ports. A migrated account also needs a live scheme matching `qualifiedSchemeHash` for ERC-1271 or ERC-4337. The unupgraded migrated core uses scheme-specific execution calldata.

## Checking copies and reserving signatures

Read each copy at one block. Pass `commitmentHigh: bytesToHex(uintToBytes(decodeStateWord(word).commitmentHigh, 32))` to `planMultichainFanout`. This encodes the high 192 bits as a left-padded word. A known full 32-byte configuration commitment also works. Omitting the field skips this check. Unanchored and native PQ copies report zero. A migrated copy retains the value from before migration, even as its reserve advances.

Use `copyStatusFromOnChainState(chainId, state, pqEpoch, initPolicyHash)` with the state returned by `verifyCloneAtBlock`. Establish the PQ epoch separately. After a module installation or revocation, supply the initial policy hash alongside the observed module address, code hash and epoch. The classical commitment omits these fields. On upgraded copies, the helper separates the active core from the preserved PQ scheme read by `readModuleRouting`.

For a migrated copy that still uses the original core, `planMultichainFanout` checks the module and its epoch against the signed migration. It looks for explicit `migraCalldata` first, then the chain snapshot, then the descriptor. Without a migration record it checks the classical update history.

Set `eagerMigra: true` to replay the descriptor's migration or pass signed `migraCalldata` directly. The planner can read archived migrations for protocols 0.3.0 through 0.5.0 but refuses to replay them. Upgraded copies require matching signed tag-0 `upgradeCalldata` to synchronize core epochs and report `diverged` without it. Pass `now` in Unix seconds to check expiry. When a copy needs both calls, MIGRA must run first. An upgrade signed for an earlier PQ epoch makes that copy `diverged` with no actions. The planner verifies signatures offline and freezes the plan. Check the target code and expiry on each network before submitting the calls.

Never route a module call through `encodeGlauxEntryCalldata` or a fan-out action in the transaction that deploys the module. EIP-6780 permits deletion in that transaction. Wait for a later block, then use `checkModuleCode(runtime, { deployedAtBlock, currentBlock })` and compare the returned full runtime hash with the signed pin. Use `assertModuleCodeStable(deployedAtBlock, currentBlock)` for the block check alone. Opcode screening cannot establish that a module is safe. Keep delegate calls disabled unless you have independently checked the literal targets and explicitly allowlisted them.

On Node.js, import the synchronous reference store from the separate `@glaux-eth/sdk/node` entry point. The main entry point stays free of filesystem imports.

```ts
import { guardBeforeSign } from "@glaux-eth/sdk";
import { FileJournalStore } from "@glaux-eth/sdk/node";

const journal = new FileJournalStore("./private/signing.json");
await guardBeforeSign(journal, record, sign);
```

Create a private directory first. All signers must share one path on a local filesystem supporting exclusive creation, atomic rename and directory sync. The store refuses corrupt files and busy locks. If a crash leaves a `.lock` file, stop all writers and verify the journal before removing only the stale lock. Deleting the journal or restoring an older copy can allow conflicting signatures.

### Signing updates with both Node and the Python recovery CLI

The CLI now reserves updates in `$XDG_STATE_HOME/glaux/sign-journals/<account>.json`. The filename uses the lowercase address including `0x`. An unset, empty or relative state home defaults to `.local/state` under the user's home directory. Copies and renames of a descriptor share that account journal. The CLI reports the path as `journal` and the scope as `account` or `explicit`.

Before switching, reconcile all previous signing histories, including copies of `<descriptor stem>.sign-journal.json`. If that file exists beside the input descriptor, the CLI stops. Keep using its path with `--journal` on every run or migrate the verified history to the account path while writers are stopped. Never overwrite an existing account journal. An explicit `--journal` selects a single recovery journal and bypasses the account default.

Keep the two formats in separate files. Use `sign-update --sdk-journal ./private/signing.json` alongside the usual signing arguments to check an existing `glaux-file-journal/v1` snapshot after reserving in the recovery journal and before signing. Passing the SDK file to `--journal` is refused. For an update, the SDK stores one `payloadHash`. The CLI accepts the same configuration digest or the same full recovery identity at that account and nonce. A digest alone cannot establish the base commitment, PQ root or old salt.

From Node, check the existing `glaux-recovery-sign-journal/v1` file inside the signing callback, after the SDK reserves the update.

```ts
import { assertNoRecoveryJournalConflict } from "@glaux-eth/sdk/node";

await guardBeforeSign(journal, { kind: "update", account, updateNonce, payloadHash: digest }, () => {
  assertNoRecoveryJournalConflict(recoveryPath, { account, updateNonce, configDigest: digest });
  return sign();
});
```

Supply `updateIdentity` alongside `configDigest` to compare the full recovery identity too. Both cross-checks are read-only and fail if the requested file is missing or invalid. A failed check leaves the local reservation in place. **Serialize signing across tools and devices.** A check and a reservation in different files are separate operations.

With `sign-update --rpc <url>`, the CLI checks a deployed account's live `state()` and refuses a target nonce at or below its current `updateNonce`. For `SET_MODULE`, it also requires nonempty runtime code matching `--module-code-hash` and rejects both `0xef01` and `0xef00` prefixes. Clearing the module skips the module code read. These checks use one block and recheck its hash before reserving. Without `--rpc`, signing remains offline and setting a nonzero module warns that its code was not checked on-chain.

## Post-quantum recovery CLI

`glaux-sdk pq-recovery` plans, signs and assembles recovery operations offline. From the `sdk/` source build, invoke `node dist/esm/cli/main.js` in place of `glaux-sdk`.

- `plan` prepares calls to bring network copies up to the head of a Recovery Descriptor.
- `pq-cert` certifies a new post-quantum reserve.
- `migra` moves the account to post-quantum mode.
- `pq-spend` prepares a spend with the post-quantum reserve.

```bash
glaux-sdk pq-recovery plan plan.json
glaux-sdk pq-recovery pq-cert --digest-only certificate.json
glaux-sdk pq-recovery migra --digest-only migration.json
glaux-sdk pq-recovery pq-spend --digest-only spend.json
```

Pass `-` in place of the input filename to read JSON from standard input. Use `--digest-only` to review the digest and operation details without loading signing keys or opening a journal.

When signing, use the same `--journal FILE` for `pq-cert` and `migra`, and a separate journal for `pq-spend`. Share each journal with every signer of the corresponding operations. Run `glaux-sdk pq-recovery --help` for JSON fields, signing inputs, and exit codes.

## viem smart account and bundler client

`toGlauxViemSmartAccount` returns an object with the members of a viem `SmartAccount` for EntryPoint v0.7. `createGlauxBundlerClient` is a small JSON-RPC client that checks every answer. This example continues the [quickstart](#quickstart) with a viem `publicClient` on the network of the account.

```ts
import { ZERO_WORD, buildCurveOpening } from "@glaux-eth/sdk";
import { createGlauxBundlerClient, toGlauxViemSmartAccount } from "@glaux-eth/sdk/viem";

const [signer0, signer1] = signers;
const smartAccount = await toGlauxViemSmartAccount({
  client: publicClient,
  address: account,
  // The two seats that sign. `pqRoot` is zero because this birth has no post-quantum fingerprint.
  opening: buildCurveOpening(
    { n: 3, slotHashes: opening.slotHashes, pqRoot: ZERO_WORD, salt: ZERO_WORD }, 0, signer0, 1, signer1,
  ),
  signer0,
  signer1,
  impl: manifest.addresses.I,
  birth, // `birth` and `entry` are needed until the account is initialized
  entry: manifest.addresses.Entry,
});
const bundler = createGlauxBundlerClient({ url: bundlerUrl, chainId: await publicClient.getChainId() });

const draft = {
  sender: smartAccount.address,
  nonce: await smartAccount.getNonce(),
  ...(await smartAccount.getFactoryArgs()),
  callData: await smartAccount.encodeCalls([{ to: recipient, value: 1n, minCallGas: 50_000 }]),
  ...(await publicClient.estimateFeesPerGas()),
  signature: await smartAccount.getStubSignature(),
};
const operation = { ...draft, ...(await bundler.estimateUserOperationGas(draft)) };
const signature = await smartAccount.signUserOperation(operation);
const hash = await bundler.sendUserOperation({ ...operation, signature });
const { success, receipt } = await bundler.waitForUserOperationReceipt({ hash });
```

- Give the account to viem directly. Passing it through viem's `toSmartAccount` would wrap the ERC-6492 signature of an undeployed account twice.
- The keys sign a gas budget for every call. Without `minCallGas` a call is simulated alone, so set it on a call that depends on an earlier call of its batch.
- `signUserOperation` refuses a `callGasLimit` below `batchCallGasFloor(calls)`. If a bundler estimates less, raise the limit before signing.
- A failed request throws `GlauxBundlerError`, whose `kind` is `network`, `timeout`, `http`, `rpc` or `response`. After any kind but `rpc`, the bundler may still hold the operation: look up its hash before signing another one.
- `waitForUserOperationReceipt` also returns the receipt of an operation that reverted. Check `success`.

## Durable EIP-5792 batches

`GlauxEip5792Adapter` keeps submitted batches in memory. On Node.js, `FileEip5792Store` lets `wallet_getCallsStatus` keep answering for them after a restart.

```ts
import { GlauxEip5792Adapter } from "@glaux-eth/sdk";
import { FileEip5792Store } from "@glaux-eth/sdk/node";

const bundleStore = new FileEip5792Store("./private/bundles.json");
const adapter = new GlauxEip5792Adapter({ chains, getAccountStatus, sendUserOperation, bundleStore });

const { id } = await adapter.wallet_sendCalls(request);
// After a restart, an adapter over the same file still knows the batch.
const { status } = await adapter.wallet_getCallsStatus(id);
for (const { bundle, status: last } of bundleStore.list()) console.log(bundle.id, last);
```

Create a private directory first, on a local filesystem that supports atomic rename and directory sync. Each write replaces the file, with mode `0600`, under a `.lock` file. The store refuses a corrupt file and a busy lock. After a crash, stop all writers before removing a stale lock. Pass `{ requireExisting: true }` when reopening a store so that a missing file is an error.

## Durable recovery capsule heads

`RecoveryCapsuleGuard` remembers the longest capsule history accepted for each account. Give it a `FileCapsuleStore` to keep that protection after a restart.

```ts
import { RecoveryCapsuleGuard, buildRecoveryCapsule, encodeRecoveryCapsule } from "@glaux-eth/sdk";
import { FileCapsuleStore } from "@glaux-eth/sdk/node";

// The candidate manifest is not canonical, so it needs the explicit opt-in.
const pins = { trustedManifest: manifest, allowNonCanonical: true };
const frame = encodeRecoveryCapsule(buildRecoveryCapsule(descriptor, pins));

// Add { requireExisting: true } when reopening an established store.
const guard = new RecoveryCapsuleGuard(new FileCapsuleStore("./private/capsule-heads.json"));
const { freshness } = await guard.acceptLive(frame, {
  ...pins,
  expectedGenesisCommitment, // recorded independently of the capsule
  provider,
});
```

A capsule that repeats or predates the accepted lineage head raises `StaleCapsuleError`. A conflicting lineage raises `EquivocationError`. To recheck freshness without updating the store, call `verifyRecoveryCapsuleLive`. The guard can store a new head with a `chain_lagging` or `unanchored_counterfactual` verdict, so check `freshness.status` before relying on the chain state.

Create a private directory first, on a local filesystem that supports atomic rename and directory `fsync`. The file has schema `glaux-capsule-store/v1` and a SHA-256 checksum. Each write takes a `<path>.lock` file, replaces the store atomically with mode `0600` and syncs the directory. The store refuses a corrupt file and a busy lock. After a crash, stop all writers before removing a stale lock. Pass `{ requireExisting: true }` as the second constructor argument when reopening an established store so a missing file is an error. Restoring an older copy rolls back the accepted head. See the [capsule reference](https://github.com/glaux-eth/glaux/blob/main/docs/sdk.md#recovery-capsules).

## Post-quantum reserve custody

A wallet can encrypt each 48-byte SLH-DSA seed on the client and persist the returned JSON envelope. Supply a 32-byte wrapping key from the device, encrypted cloud service or recovery factor, or supply a passphrase. The wallet controls factor access and when to run a health check.

```ts
import {
  createPqHealthcheckChallenge, openCustodiedSlhSigner, sealPqSeed,
  signPqHealthcheck, verifyPqHealthcheck,
} from "@glaux-eth/sdk";

const envelope = await sealPqSeed(seed, { account, slotIndex: 0, factorKind: "device-enclave" }, kek);
const signer = await openCustodiedSlhSigner(envelope, kek, counterStore);
const challenge = createPqHealthcheckChallenge();
const signature = await signPqHealthcheck(signer, challenge);
const healthy = verifyPqHealthcheck(signer.pk, challenge, signature);
```

Use `validatePqSeedEnvelope` to parse a stored envelope, `unsealPqSeed` to recover a caller-owned seed, and `rekeyPqSeedEnvelope` to rotate its wrapping factor. Before activating a reserve, call `validatePqReserveCustody(slots, 2)` with a stable provider or location identifier for each active slot. At least two independent providers must be accessible in everyday use.

### Seeds from a steel backup

`pqSeed` derives reserve seeds offline from a 256-bit backup. The SDK exports the derivation domain as `PQ_SEED_SPEC_VERSION` (`glaux-pq-v1`) and the coordinate bounds as `PQ_SEED_UINT32_MAX` and `PQ_SEED_UINT64_MAX`. `buildPqSeedVectors()` serializes to the same known-answer JSON as `scripts/tools/glaux_pq_seed.py --vectors`.

```ts
import {
  deriveMasterPrk, deriveSlhDsa128sSeed, ephemeralPqSeedBuffer, sealPqSeed, validateBackupPassphrase,
} from "@glaux-eth/sdk";

if (typeof kek === "string") validateBackupPassphrase(kek);
// `entropy` is the raw 32-byte entropy of the 24 words, not the 64-byte BIP-39 seed.
const prk = deriveMasterPrk(entropy, "bip39", undefined, { bip39Passphrase });
const envelope = await ephemeralPqSeedBuffer(prk, () =>
  ephemeralPqSeedBuffer(deriveSlhDsa128sSeed(prk, 0, 0), (seed) => sealPqSeed(seed, binding, kek)));
```

- Raw BIP-39 entropy excludes the optional passphrase (25th word). Pass it as `bip39Passphrase`, otherwise the steel plate alone derives the reserve keys. SLIP-0039 already binds its passphrase, so the `slip39` source refuses one.
- Record the source, any wallet salt, the chain scope, account index and rotation epoch with the backup. A different value gives different keys. Scope `0` is for multichain reserve keys.
- Seeds from one backup are compromised together. Use a separate backup for each reserve key that must fail independently.
- A wallet salt is empty or at least 16 bytes. `validateBackupPassphrase` requires 12 code points after trimming surrounding separators and 6 distinct visible characters. It rejects numeric-only PINs. Backup passphrases and BIP-39 passphrases use the Unicode 15.0 repertoire for consistent validation and normalization.
- `ephemeralPqSeedBuffer` clears the caller's buffer after the callback completes, including after an asynchronous callback settles. `zeroizePqSeedBuffer` clears it immediately. The JavaScript engine can keep other copies.
- Input validation in `pqSeed` uses `TypeError` and `RangeError`, outside `GlauxError`.
- The lower-level helpers are `pqSeedHkdfExtract`, `pqSeedHkdfExpand`, `deriveArgon2Salt`, `deriveSlhDsa128sPkSeed`, `deriveLeansphincsPkSeed`, `deriveLeansphincsKeygenSeeds` and `deriveLeansphincsSeed`.
- The `isActive` predicate of `scanAccountGap` must be synchronous and return a boolean. A returned promise throws `TypeError`. For a network lookup, scan the window first and query its entries.

## Security and status

- **Testnet candidate.** The `v0.6.0` (k1) testnet core is deployed on four Sepolia testnets for testing. EIP-5792 requires a manifest with a deployment record for the configured network.
- **SLH-DSA usage tracking (stateless signatures).** Pure `SLH-DSA-SHA2-128s` is stateless: the signature counter never enters the signature, so losing or rolling back the counter does not expose the secret key or invalidate future signatures. `LocalSlhSigner` increments and persists a `SlhCounterStore` before signing only to track cumulative invocations toward the key's lifetime signing budget (`q_s`). Use a shared, durable `SlhCounterStore` across any installation using the same key, and never restore stale counter copies or let copies sign with independent counters. `LocalSlhSigner` enforces no upper bound; [Specification §6.1](https://github.com/glaux-eth/glaux/blob/main/docs/spec/spec-part-02.md#61-reserve-at-creation) requires evidence of enforced per-installation limits and bounded installation count before PQ qualification, so this remains an open qualification requirement. `InMemorySlhCounterStore` is for tests only.
- **Journal before signing.** Route every configuration change, post-quantum certificate, MIGRA, post-quantum module change and core upgrade through `guardBeforeSign` with a durable `JournalStore`. Two different authorizations for the same counter or root fork the account across networks.
- **Message signatures are authorizations.** An ERC-1271 or ERC-6492 signature leaves no nonce on chain. Its `validUntil` is the latest time it can be valid: before then, validity still depends on the account's current configuration commitment and quorum at the verification block. Keep expiries short and show the user what they sign.
- **Untrusted inputs.** Decoders and the manifest loader are strict and fail closed. Providers are treated as untrusted: read state from independent endpoints before signing.

See the [client guidance](https://github.com/glaux-eth/glaux/blob/main/docs/client-guidance.md) for the full list of client obligations, and [SECURITY.md](https://github.com/glaux-eth/glaux/blob/main/SECURITY.md) to report a vulnerability.

## Development

```bash
npm ci --ignore-scripts
npm run typecheck   # library, tests
npm run build       # dist/esm, dist/cjs, dist/types
npm test            # needs the build, and Python with scripts/requirements.lock for the cross-language test
```

The cross-language parity test runs the Python reference codecs. It looks for `GLAUX_PYTHON`, then `../.venv/bin/python`, then `python3`. Set up the virtual environment from the repository root with the locked packages in `scripts/requirements.lock`.

## License

MIT. See [LICENSE](https://github.com/glaux-eth/glaux/blob/main/sdk/LICENSE).
