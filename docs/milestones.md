# Milestones and Public Roadmap

This page lists the open qualification and release work first, followed by a concise index of historical releases (full release notes live in [CHANGELOG.md](../CHANGELOG.md)). Acceptance criteria for each claim live in [docs/evidence.md](evidence.md), and [docs/assurance-status.md](assurance-status.md) separates completed local checks from the open external audit and post-v1 work.

## Before mainnet use

The frozen `v0.6.0` core (`d7dfcb46`, `canonical: false`) is live on [four Tier 1 testnets](multichain.md#live-tier-1-testnets-v060-pre-canonical-candidate-canonical-false). End-to-end multi-testnet qualification, an external audit and the post-audit canonical ceremony remain open. No canonical salts or deployment exist yet. The [README status](../README.md#status) summarizes the current release.

## v0.15.0 milestone

Release `v0.15.0` (2026-12-30) includes the local, undeployed [k2 core candidate](../deploy/glaux-k2-testnet-candidate.json) (`canonical: false`). The frozen `v0.6.0` k1 core remains the live testnet baseline. Checked items are included in this release; unchecked items remain open qualification work.

- [ ] Complete physical device qualification ([#26](https://github.com/glaux-eth/glaux/issues/26)). The [December 29 reports](device-testing.md#safari-reports-from-2026-12-29) cover two Safari passkey rows, both `founder-verified` for WebAuthn only. Six rows remain `untested`.
- [ ] Record per-network costs ([#3](https://github.com/glaux-eth/glaux/issues/3)) and live bundler submission, admission and inclusion ([#4](https://github.com/glaux-eth/glaux/issues/4)).
- [x] Add the `v0.15.0` changelog entry.
- [x] Separate local assurance, the external audit and post-v1 scope ([#6](https://github.com/glaux-eth/glaux/issues/6)). [Assurance status](assurance-status.md)
- [x] Publish the [device probe](device-probe/README.md) and [device testing protocol](device-testing.md).
- [x] Publish the [`hegota-devnet-1` runbook](hegota-devnet1-runbook.md) and its [offline preparation tool](../scripts/testnet/hegota_devnet1_prep.py). The runbook is a pre-launch snapshot and claims no devnet results.
- [x] Publish the [#46 recovery bundle](proofs/issue-46/README.md) for Ethereum and Arbitrum Sepolia.
- [x] Publish the [#47 probe bundle](proofs/issue-47/live-v060-matrix.md) for the four Sepolia testnets.

The [external audit](assurance-status.md#b-independent-external-audit-open--pending-funding) remains open and pending funding. The [assurance table](assurance-status.md#c-deferred-work-and-pre-mainnet-checks) separates post-v1 research (#7), post-audit optimizations (#8) and the completed interoperability study (#44) from the checks below.

### Testnet qualification checklist

The 2026-12-17 broadcasts completed deployment of the `v0.6.0` pre-canonical candidate (`canonical: false`) on Ethereum Sepolia (11155111), Arbitrum Sepolia (421614), Base Sepolia (84532), and OP Sepolia (11155420). Three networks reused both verifiers. See the [shared CREATE2 addresses, deployment transaction hashes and verification commands](multichain.md#live-tier-1-testnets-v060-pre-canonical-candidate-canonical-false).

The [offline readiness check](../scripts/tools/verify_v012_release_readiness.py) lists five operator items as pending by default because it inspects offline records only. The #46 bundle, the #47 bundle, and the npm `alpha` publication of `0.12.0` appeared after the `v0.12.0` release. The table distinguishes their results from the remaining qualification work.

| Item | Published and remaining evidence |
|---|---|
| [#3](https://github.com/glaux-eth/glaux/issues/3) Per-network costs | Use the [receipt collector](../scripts/testnet/collect_cost_receipts.py) to record comparable transactions, including rollup data fees where applicable. |
| [#4](https://github.com/glaux-eth/glaux/issues/4) ERC-4337 bundler testing | Record live simulation, admission and inclusion outcomes for each tested provider and profile. |
| [#46](https://github.com/glaux-eth/glaux/issues/46) Live recovery | [Published bundle](proofs/issue-46/README.md) for recovery and ordered delivery across Ethereum and Arbitrum Sepolia with software signers. Physical signer qualification remains open under [#26](https://github.com/glaux-eth/glaux/issues/26). [Recovery runbook](recovery-proof-runbook.md) |
| [#47](https://github.com/glaux-eth/glaux/issues/47) Live interoperability | [Published bundle](proofs/issue-47/live-v060-matrix.md) of read-only ERC-4337 gas estimates (Base, Arbitrum and OP Sepolia met the 500,000 gas limit; Ethereum Sepolia exceeded it at `714,172` for raw P-256) and deployless ERC-6492 checks on all four testnets. Funded submission, admission, inclusion and third-party verifiers remain open. [PQ-AA matrix](pq-aa-matrix.md) |
| [#5](https://github.com/glaux-eth/glaux/issues/5) SDK npm publication | `@glaux-eth/sdk` `0.12.0` shipped on npm (`latest` and `alpha` dist-tags; `npm install @glaux-eth/sdk`; initially published under `alpha` on 2026-12-21 and promoted to `latest` on 2026-12-22); publication of `0.15.0` to npm remains pending. |

## Other work before mainnet

- **Physical devices ([#26](https://github.com/glaux-eth/glaux/issues/26)).** The two Safari passkey rows in the [hardware matrix](device-testing.md#hardware-qualification-matrix) are `founder-verified` for WebAuthn only. The six `untested` rows cover Chrome on macOS and Android, YubiKey, Ledger, Trezor and RP ID survival.
- **Bundlers ([#4](https://github.com/glaux-eth/glaux/issues/4), [#47](https://github.com/glaux-eth/glaux/issues/47)).** Measure live EntryPoint v0.7 admission and inclusion. The [#44 study](https://github.com/glaux-eth/glaux/issues/44) covered SDK hashing for newer EntryPoints and [local ERC-7579 interoperability](erc7579-interop.md#offline-harness-and-upstream-deployments).
- **Migration and replay ([#7](https://github.com/glaux-eth/glaux/issues/7), [#8](https://github.com/glaux-eth/glaux/issues/8)).** Test `MIGRA` and `pqSpend` across testnets with real signers. Measure long-history replay on an untouched copy, including creation and live rollup data fees. [Verification matrix](evidence.md#verification-matrix)
- **Optional modules.** All optional contracts are off by default. The PQ and classical policy modules already provide rolling 24-hour caps, 1-hour to 30-day delay queues, emergency freeze and cancellation. `GlauxDefiSessionValidator` adds ERC-7579 session keys with function allowlists, ETH and call caps, and a guardian freeze. Its independent audit and live bundler admission remain open. The separate [`glaux-eth/pq-stark-prover`](https://github.com/glaux-eth/pq-stark-prover) verified 128 SLH-DSA signatures in a four-layer recursive proof on Ethereum Mainnet using synthetic operation hashes. [Companion Mainnet demo](post-quantum.md#transparent-stark-prover-and-verifier) Independent audits, policy and proof-system qualification, ERC-7562 and public bundler admission of aggregated operations, and broader third-party module interoperability remain open. `pq-compact-module` is a retired private benchmark archive for the off-by-default Falcon-512 `CompactModule v2`. Local tests use mocks and fixtures for that module interface. [Daily modules and qualification](post-quantum.md#daily-modules-and-qualification)
- **Client tooling.** The SDK’s `planMultichainFanout` and recovery CLI’s `plan-exit` provide offline plans. A full end-user recovery UI remains open.
- **Audit.** glaux is unaudited — testnets only. External red-team review and an independent security audit remain open (pending funding, no date is set). [Security policy](../SECURITY.md#audit-status-and-mainnet-policy)
- **Canonical deployment.** A canonical deployment would require per-network qualification, an independent audit and a ceremony to produce canonical `P256_SOFT_HASH`, `SLH_VERIFIER_HASH`, `CHECKS_HASH`, and `COLD_HASH` literals, canonical salts and manifests, and canonical addresses ([network qualification](#network-qualification)).

## Open items after v0.1.0

The table tracks open and in-progress workstreams since `v0.1.0` alongside available evidence.

| Item | Status | Scope and next step |
|---|---|---|
| **Moving funds from a seed-phrase wallet** | SDK sweep planning implemented in `@glaux-eth/sdk` `0.15.0` (`planEoaSweep`, `GlauxVault.planSweep`, `planSponsoredVaultSweep`); public-testnet demonstration and end-user wallet UI open | The [SDK](sdk.md#migration-from-an-externally-owned-account) plans an assisted transfer from an existing single-key wallet to a glaux account at its own address. Demonstrating that transfer on a public test network and building an end-user wallet UI remain open. The separate [same-address migration suite](eip7851-migration.md) implements draft EIP-7851 and EIP-8151 in a local simulation. The [devnet runbook](hegota-devnet1-runbook.md) records no live migration results. |
| **Independent recovery client and exit demonstration** | Local prototype hardened; two-testnet software demo published, real-device exit open | An independent Python recovery CLI prototype (`scripts/recovery/cli.py`, zero runtime dependency on `scripts/oracle/`) unwraps EntryPoint v0.7 transactions, verifies descriptor signatures offline, and passes two-chain local Anvil E2E tests. The [#46 demonstration](proofs/issue-46/README.md) used software signers on Ethereum and Arbitrum Sepolia. Recovery with independent commercial devices remains open ([evidence](evidence.md), [recovery walkthrough](recovery-walkthrough.md)). |
| **Recovery descriptor and unknown-address discovery** | Indexed `Discover` and authenticated client discovery implemented; public-network scan cost open | The non-secret `glaux.recovery-descriptor.v1` JSON schema, pruned-log reconciliation, and curve-key discovery through indexed `Discover(slotHash)` logs with pinned-block checks ([Specification §7.9](spec/spec-part-03.md#79-recovery)) are verified on local Anvil chains. Live public-network scan cost and pruned-RPC historical mainnet probes remain open ([evidence](evidence.md), [client guidance](client-guidance.md#optional-independent-exit-profile-and-recovery-descriptor)). |
| **Reproducible account comparison fixtures** | Local Anvil fixtures reproduced; public testnets and passkey comparators open | Out-of-tree comparative fixtures (`scripts/e8/`) and the [isolated `v0.6.0` rerun](e8-comparative-fixtures.md#isolated-chain-b-recovery) measure untouched-network recovery locally, and [`SafeEoaAnnualMatrix.t.sol`](../test/comparison/SafeEoaAnnualMatrix.t.sol) / [`annual_cost_matrix.py`](../scripts/tools/annual_cost_matrix.py) compare annual costs. A full two-chain Anvil rerun on current bytecode, public multi-testnet runs, rollup L1 data fees, non-`secp256k1` comparators, and external Safe fork cells remain open. |
| **Long-history replay cost curve** | Local Foundry curves measured; rollup L1 fees open | Local Foundry curves for `1`, `10`, `50`, `100`, and `255` rotations plus chunked catch-up on Osaka and Prague are published in [`replay-cost-curve.md`](replay-cost-curve.md) on an anchored clone. Birth cost on an untouched copy, live rollup L1 data-fee measurements, and archive-free recovery on public networks remain open ([evidence](evidence.md)). |
| **External security audit and red-team review** | Internal analysis published; independent audit and external red-team review remain open (pending funding, no date is set). | Pre-audit security analysis re-examined the cross-signature `r`-value check and kept it not adopted ([quorum independence and `r`-value analysis](quorum-and-r-value-analysis.md), [Specification §10.4](spec/spec-part-04.md#104-limits-and-qualification-gates)). An independent external security audit of the contracts and client safeguards remains open. No bug bounty exists. |
| **TypeScript client SDK and wallet client** | `@glaux-eth/sdk` `0.15.0` in this release (`0.12.0` shipped on npm, [Issue #5](https://github.com/glaux-eth/glaux/issues/5); publication of `0.15.0` to npm pending); full end-user wallet open | [`sdk/`](../sdk/README.md) ([TypeScript SDK](sdk.md)) implements the safeguards from [client guidance](client-guidance.md), EIP-5792 batching, `GlauxVault`, recovery, multichain catch-up planning, and opt-in module builders. An automated fan-out relayer, a full end-user recovery UI and signer qualification remain open ([Specification §10.5](spec/spec-part-04.md#105-client-and-contract-obligations)). |
| **Commercial device, WebAuthn RP ID, and prompt-count qualification** | Two of eight hardware qualification matrix rows (both Safari passkey rows) are founder-verified for WebAuthn only; the other six rows remain untested. Prompt counts and RP ID survival are untested ([device testing](device-testing.md)) | Test commercial passkey managers, FIDO2 security keys via CTAP after app/domain removal (WebAuthn `clientDataJSON` layout and mandatory UP/UV flags), real OS confirmation prompt counts, hardware wallets (chain-agnostic EIP-712 domain without `chainId`), and hardware capable of holding FIPS 205 SLH-DSA keys ([keys and signatures](keys-and-signatures.md), [evidence](evidence.md), [Specification §5.2](spec/spec-part-02.md#52-key-types), [Specification §9](spec/spec-part-03.md#9-device-compatibility)). |
| **Readable authorization for key type `4`** | Implemented ([Issue #2](https://github.com/glaux-eth/glaux/issues/2)); hardware display unverified | Key type `4` (`SECP256K1_EIP712`) signs readable typed fields per operation family under the chainless EIP-712 domain. Testing how real hardware wallets render these structs remains open; until verified, protection against a deceptive requester still depends on independent verification by at least one signer ([client guidance](client-guidance.md), [threat model](threat-model.md#declared-limits)). |
| **ERC-4337 bundler acceptance of P-256 validation through `0x100`** | [Sepolia gas estimates recorded](pq-aa-matrix.md), funded submission pending | The [read-only probes](proofs/issue-47/live-v060-matrix.md) leave the P-256 backend unverified. Confirm `0x100` use and publish admission and inclusion outcomes per network. The native path is unaffected ([Specification §7.2](spec/spec-part-03.md#72-erc-4337-spending)). |
| **ERC-4337 account creation with software P-256 verification** | [Local validation tested](bundler-and-erc6492.md#local-erc-4337-validation-matrix). Live fallback unverified. | Creating an account through ERC-4337 with software P-256 verification requires a high verification gas limit, and some bundlers may refuse it. Measure on the release build and publish per-network results; the native path is unaffected. |
| **ERC-6492 end-to-end testing** | Local tests and [deployless checks on four testnets](proofs/issue-47/live-v060-matrix.md). Third-party verifiers remain open. | `test/entry/GlauxErc6492E2E.t.sol` verifies counterfactual, key-rotation, and post-MIGRA ERC-6492 flows locally against `GlauxEntry`; testing against third-party ERC-6492 verifiers on public networks remains open ([Specification §5.8](spec/spec-part-02.md#58-atomic-creation-with-full-proofs), [Specification §7.3](spec/spec-part-03.md#73-message-signatures)). |
| **Formal post-quantum proofs** | Deferred work | glaux claims no proven quantum resistance ([post-quantum design](post-quantum.md), [Specification §3](spec/spec-part-01.md#3-assumptions)). Complete QROM proofs for SLH-DSA (and future schemes such as ML-DSA), verify the SLH-DSA security bound for the declared signing workload, qualify the reserve-possession and certificate proof domains, and complete cryptographic analysis of the 160-bit, 192-bit, and 256-bit comparison widths ([Specification §5.7](spec/spec-part-02.md#57-signature-domains), [Specification §6.1](spec/spec-part-02.md#61-reserve-at-creation), [Specification §6.7](spec/spec-part-02.md#67-consequences-of-broken-curves)). |
| **Residual quorum assurance for correlated or third-party keys** | On-chain analysis and 10-pair / invariant suite shipped; external audit review open | Per-slot vote binding and [quorum independence and `r`-value analysis](quorum-and-r-value-analysis.md) with [`QuorumIndependenceMatrix.t.sol`](../test/assurance/QuorumIndependenceMatrix.t.sol) prove the on-chain security theorem across all 10 classical pairs and the impossibility boundary for known-secret correlated keys; independent external audit review remains open ([threat model](threat-model.md#open-questions-and-proof-obligations)). |
| **Fee reduction, data-fee rollups, and software P-256 networks** | Ongoing planned work | Reduce transaction fees across operations, reduce base-layer data-fee overhead on data-fee rollups where longer glaux signatures cost more than Safe, and qualify the deterministic software P-256 verifier path on networks without `0x100` ([Specification §4.1](spec/spec-part-01.md#41-measurement-method)–[§4.4](spec/spec-part-01.md#44-network-and-release-qualification), [Specification §5.2](spec/spec-part-02.md#52-key-types)). Publish every improvement as a measured, dated result alongside any operations where glaux costs more; see [comparison](comparison.md). |
| **Network qualification, test-network demonstration, and canonical deployment** | Two-chain classical recovery demonstrated. Full qualification and canonical deployment remain open. | Complete per-network qualification and real test-network inclusion measurements before deploying canonical contracts or advertising network support. Extend the [two-chain recovery demonstration](proofs/issue-46/README.md) to cover `MIGRA` and post-migration spending. |
| **Extended assurance and recovery validation** | Ongoing | The [mutation catalog](../scripts/tools/run_mutation_campaign.py) lists 153 targets, including 115 mutants across 26 module sources. Earlier local runs killed 29/29 core targets, 7/7 `GlauxCoreReplacementV2` upgrade targets, 20/20 EIP-7851/8151 targets (`12` `eip7851-*` and `8` `eip8151-*`), and 63/63 earlier module targets. [`CorrelatedKeyAndDelayedDelivery.t.sol`](../test/assurance/CorrelatedKeyAndDelayedDelivery.t.sol) and [`QuorumIndependenceMatrix.t.sol`](../test/assurance/QuorumIndependenceMatrix.t.sol) cover correlated keys, delayed delivery, all 10 classical key pairs, and stateful honest-oracle quorum invariants locally. The independent external audit, long fuzzing campaigns with per-commit seeds, and recovery and delayed-delivery validation under lagging networks, lost off-chain artifacts, and pruned RPC history remain open. [Specification §7.9](spec/spec-part-03.md#79-recovery), [Specification §10.4](spec/spec-part-04.md#104-limits-and-qualification-gates) |
| **Core upgrade module qualification** | PQ-only channel implemented on the frozen `v0.6.0` core | `GlauxCoreReplacementV2` shipped as an opt-in target in `v0.11.0`. Qualify the replacement core, measure the full paths and complete independent review. [Specification §8](spec/spec-part-03.md#8-code-upgrades) |
| **Everyday post-quantum scheme** | Experimental daily and STARK modules implemented locally. Independent audit and qualification are open. | Qualify a lighter everyday post-quantum scheme and compatible hardware and WebAuthn signing, including ML-DSA (FIPS 204) once on-chain verification is practical. Two post-quantum keys can install a qualified daily module after MIGRA. The core reserve accepts SLH-DSA-SHA2-128s. [Specification §6.5](spec/spec-part-02.md#65-spending-after-migra) |

## Before any mainnet use

[`codehash.lock`](../codehash.lock) pins the local `v0.15.0` (`k2`) core and opt-in contracts for reproducible builds. The [k2 manifest](../deploy/glaux-k2-testnet-candidate.json) records local salts and constructor pins for testnet qualification. The [k1 manifest](../deploy/glaux-k1-testnet-candidate.json) records the live `v0.6.0` testnet deployments. The post-audit ceremony will establish canonical salts, literals and addresses. Mainnet use requires all pre-mainnet items in the [roadmap](#open-items-after-v010) and [verification matrix](evidence.md#verification-matrix), including the following checks.

1. Residual quorum assurance for correlated or third-party keys.
2. Remaining fault injection, mutation testing, and long fuzzing campaigns recorded per commit.
3. Full contract and client review, external red-team review and an independent security audit.
4. Confirmed test-network gas and fee measurements with real inclusion evidence and independent verification of measurement records.
5. Per-network qualification and canonical deployment.
6. Recovery and delayed-delivery validation under lagging networks, missing public artifacts, and pruned RPC history.

Any controlled mainnet experiment requires a separately documented scope and its own prerequisites; a small amount of funds alone is not an exemption.

## Network qualification

Constructors are network independent. The manifest for the frozen `v0.6.0` contract baseline records deterministic salts, constructor pins, and the four testnets that passed live core checks. Full per-network release qualification, broader multi-testnet demonstrations (including physical signers and `MIGRA`), and the post-audit canonical ceremony remain open. [Candidate and deployment evidence](evidence.md#v060-pre-canonical-candidate)

No network is declared qualified yet, and no canonical deployment exists. Account creation is planned on Ethereum, Base, and Arbitrum. The final set of networks depends on deployment and support.

Before any network is declared qualified and before canonical contracts are deployed there, per-network qualification must verify:

- Presence and permanence of the deterministic deployment proxy ([Specification §5.1](spec/spec-part-02.md#51-components-and-addresses), [Specification §11.4](spec/spec-part-04.md#114-independent-oracle-and-parity)).
- Reproducible bytecode and identical canonical addresses for all core components, checked against the code-hash lock ([Specification §5.1](spec/spec-part-02.md#51-components-and-addresses)).
- EVM compatibility and chain ID behaviour (replay isolation is not guaranteed between networks that reuse the same chain ID; [Specification §3](spec/spec-part-01.md#3-assumptions), [Specification §10.2](spec/spec-part-04.md#102-guarantees)).
- P-256 precompile presence and conformance at address `0x100` (EIP-7951 on Ethereum, RIP-7212 on rollups), including malformed return handling, or separate qualification and cost measurement of the software P-256 verifier where absent ([Specification §5.2](spec/spec-part-02.md#52-key-types)). [Historical measurements](spec/spec-part-01.md#3-assumptions) recorded the P-256 precompile on Ethereum, Base, Optimism and Arbitrum. The [bundler estimates](proofs/issue-47/live-v060-matrix.md) do not identify which P-256 implementation ran.
- Per-call gas-guard overhead constant on the release bytecode for that network and fork, plus complete fee measurements (execution, calldata, base-layer data fees, and operator fees) and end-to-end operation ([Specification §4.1](spec/spec-part-01.md#41-measurement-method), [Specification §4.4](spec/spec-part-01.md#44-network-and-release-qualification), [Specification §7.1](spec/spec-part-03.md#71-native-spending), [Specification §11.5](spec/spec-part-04.md#115-gas)).
- Separate runtime verification of ERC-4337 bundler acceptance where ERC-4337 is used.

Qualified networks, unmet requirements, and exclusions will be published together with canonical addresses once qualification is complete. A network without the canonical dependencies cannot operate an account until those dependencies are published and qualified there ([Specification §10.4](spec/spec-part-04.md#104-limits-and-qualification-gates)).

## Candidate items under study

- **ERC-6492 beyond the initial end-to-end test.** Broader scope beyond confirming `GlauxEntry` compatibility with ERC-6492 verifiers is under study.
- **On-chain EntryPoint upgrade.** The `@glaux-eth/sdk` `0.7.0` release shipped off-chain `userOpHash` helpers for EntryPoint `v0.8` and `v0.9`. The immutable account uses EntryPoint v0.7. A later on-chain version requires the code-update channel or a new account implementation. [Specification §5.1](spec/spec-part-02.md#51-components-and-addresses)
- **Live bundler and paymaster API clients.** The SDK already ships EIP-5792 batching, `GlauxVault`, `preflightGuards`, `sponsoredSweep` and EntryPoint `v0.8`/`v0.9` hash helpers. [Integration kit](sdk.md)
- **Broader WebAuthn compatibility and device testing.** Testing real passkey managers and FIDO2 security keys while keeping user verification mandatory ([Specification §5.2](spec/spec-part-02.md#52-key-types)).

## Settled pre-canonical design decisions

The default PQ reserve at creation, eager client fan-out for key revocations, the core bytecode freeze in Issue #42, retention of readable EIP-712 structs, and the supported v1 configuration are recorded in the [pre-canonical v1 ADR](adr-pre-canonical-v1.md). Qualification of individual core replacement modules remains a separate prerequisite for publication or activation ([Specification §8](spec/spec-part-03.md#8-code-upgrades)).

## Release history

Full per-release details, bytecode tables, and verification counts live in [CHANGELOG.md](../CHANGELOG.md) and [docs/evidence.md](evidence.md). The summaries below preserve milestone provenance across the release line.

### What v0.15.0 adds

Adds the local k2 core candidate, two-key signing and recovery capsule checks in the recovery web app, five SDK helpers for migrated accounts, and the opt-in `GlauxCoa7579Validator` with a per-operation fee cap. The release also records two Safari passkey qualification reports and enforces the post-`MIGRA` snapshot `update_nonce` freeze across recovery clients. [Changelog](../CHANGELOG.md#0150---2026-12-30)

### What v0.14.0 adds

Adds the opt-in `GlauxDefiSessionValidator` ERC-7579 session-key module (`codehash.lock` pinned 49 entries at v0.14.0), custom-chain runtime pinning, offline multichain catch-up, in-page encrypted backup decryption, and a deterministic offline packager (`package_recovery_web.py`) for `apps/recovery-web`, the offline `glaux-sdk pq-recovery` CLI, opt-in `--include-migra` planning in `scripts/recovery/`, the hardware qualification record format (`glaux-device-qualification/1`), and `@glaux-eth/sdk` `0.14.0` (`defiSession`, `coaGate`, log-free `recovery/capsule` + `FileCapsuleStore`, `pqSeed`, `webauthnPqcCose`, `ensipPqDiscovery`, and eager-`MIGRA` fanout parity). All eight rows in the [hardware matrix](device-testing.md#hardware-qualification-matrix) were `untested` when `v0.14.0` shipped on 2026-12-27. Core contracts remain frozen at `v0.6.0`. [Changelog](../CHANGELOG.md#0140---2026-12-27)

### What v0.13.0 adds

Adds the opt-in `StarkBatchAggregatorV2`, `GlauxActivation` pre-`MIGRA` storage guard, `GlauxStagioniEscrow` inheritance escrow, experimental `GlauxCapabilityFragmentAccount`, zero-server `apps/recovery-web` browser app (including post-quantum reserve certificates and `MIGRA` planning), offline `coa-lint` physical custody and policy-rotation linter, `hegota-devnet-1` preparation and live RPC probe tooling, published Issue #46 and #47 testnet bundles, and `@glaux-eth/sdk` `0.13.0` (`@glaux-eth/sdk/viem`, `FileEip5792Store`, EIP-8141 helpers, `coaLint`, `stagioni`, and `capabilityFragments`). Core contracts remain frozen at `v0.6.0`. [Changelog](../CHANGELOG.md#0130---2026-12-24)

### What v0.12.0 adds

Adds qualification and deployment tools, device probes, a manifest-pinned recovery verifier, an offline PQ-AA report aggregator, and `@glaux-eth/sdk` `0.12.0` (ERC-8441 stealth meta-address retirement, FIPS 203 ML-KEM-768 validation, stricter sweep-log and journal handling, offline EOA sweep example). Core contracts remain frozen at `v0.6.0`. [Changelog](../CHANGELOG.md#0120---2026-12-18)

### What v0.11.0 adds

Adds the opt-in dual ERC-7579 policy validator/hook (`GlauxClassicalPolicyValidator`), pluggable-verifier replacement core (`GlauxCoreReplacementV2`), OP Stack and Arbitrum L1 state-root oracles, relayable EIP-8151 vouches, stealth-receive sweeps, eager migration/upgrade planning, and cross-tool signing journal checks. [Changelog](../CHANGELOG.md#0110---2026-12-16), [release evidence](evidence.md#v0110-module-and-client-evidence)

### What v0.10.0 adds

Adds experimental `Poseidon2DeepFriBatchVerifier`, constructor-immutable `SCHEME_ID` on `StarkBatchAggregator` and `GlauxStarkDailyValidator`, draft EIP-7851/EIP-8151 EOA migration contracts, and `@glaux-eth/sdk` `0.10.0`, alongside the standalone `slh-dsa-verifier` `v0.1.0` package. Core contracts remain frozen at `v0.6.0`. [Changelog](../CHANGELOG.md#0100---2026-12-15), [release evidence](evidence.md#v0100-module-and-client-evidence)

### What v0.9.0 adds

Adds opt-in pre-`MIGRA` classical policy (`GlauxClassicalPolicyModule`), L1 keystore anchor and L2 mirror (`GlauxKeystoreAnchor`, `GlauxL2KeystoreAdapter`), `GlauxStarkDailyValidator`, experimental `TransparentFriBatchVerifier`, PQ account-facts lenses, and `@glaux-eth/sdk` `0.9.0` preflight and sponsored-sweep helpers. [Changelog](../CHANGELOG.md#090---2026-12-14)

### Releases v0.2.0 through v0.8.0

- **`v0.8.0` ([Changelog](../CHANGELOG.md#080---2026-12-13)):** Expands opt-in modules (`Glaux7579Adapter` `1.1.0` aggregator support, `StarkBatchAggregator`, `GlauxPqDailyModule`, `GlauxPqPolicyModule`) and offline STARK/keystore verifiers on the frozen `v0.6.0` core; `@glaux-eth/sdk` `0.8.0` shipped with the STARK and policy builders.
- **`v0.7.0` ([Changelog](../CHANGELOG.md#070---2026-12-13)):** Keeps `src/` frozen at `v0.6.0`; adds `GlauxVault`, EntryPoint `v0.8`/`v0.9` hash helpers, durable Node file journaling, ERC-7562/ERC-7579 suites, and recovery/PQ-AA verification tooling.
- **`v0.6.0` ([Changelog](../CHANGELOG.md#060---2026-12-11), [candidate evidence](evidence.md#v060-pre-canonical-candidate)):** Establishes the frozen pre-canonical core baseline (`d7dfcb46`) with native `n = 0` PQ-only birth, opt-in ERC-7579 modularity (`Glaux7579Adapter`, 8-slot core frame guard, `O(1)` kill-switch), sender-aware ERC-1271 relay, and offline address verification.
- **`v0.5.0` ([Changelog](../CHANGELOG.md#050---2026-12-11), [candidate evidence](evidence.md#v050-pre-canonical-candidate)):** Adds the PQ-only user-controlled core upgrade channel ([Specification §8](spec/spec-part-03.md#8-code-upgrades)), independent clear signing, encrypted reserve seed custody, and cross-language recovery descriptor round-trips.
- **`v0.4.0` ([Changelog](../CHANGELOG.md#040---2026-12-10), [evidence](evidence.md#release-v040-local-measurements)):** Introduces `@glaux-eth/sdk`, hardens core call-overhead (`CALL_OVERHEAD_NEW_ACCOUNT`) and `SLH_VERIFIER_HASH` pins, and adds write-before-sign recovery journaling and the `call_overhead` qualification gate.
- **`v0.3.0` ([Changelog](../CHANGELOG.md#030---2026-12-08)):** Eliminates quadratic update-replay memory (`O(1)`), adds the `100%` `src/` branch-coverage gate, ERC-4337 recovery unwrapping, local ERC-6492 E2E tests, and deterministic deployment/qualification tooling.
- **`v0.2.0` ([Changelog](../CHANGELOG.md#020---2026-12-07)):** Adds readable EIP-712 typed data for key kind `4`, post-MIGRA ERC-4337/ERC-1271 forwarding, EIP-7702 module blocking, `P256_SOFT_HASH` pinning, indexed `Discover`, and the Osaka `2^24` MIGRA gas grid.

### What v0.1.0 delivers

Release `v0.1.0` published the initial immutable 2-of-3 / 2-of-4 smart account core (`GlauxAccount`, `GlauxCold`, `GlauxChecks`, `GlauxEntry`), P-256 (`0x100` + vendored software fallback) and Pure SLH-DSA-SHA2-128s verifiers, atomic account creation with post-quantum fingerprints, chain-agnostic updates and MIGRA, built-in post-quantum spending, independent Python oracle parity, and the normative specification ([overview](overview.md), [Changelog](../CHANGELOG.md#010---2026-12-03)). Permanent design boundaries are documented in [threat model](threat-model.md#declared-limits).

## How to contribute

Open items and roadmap work are tracked as [issues](https://github.com/glaux-eth/glaux/issues) in [`github.com/glaux-eth/glaux`](https://github.com/glaux-eth/glaux). Submit changes through [pull requests](https://github.com/glaux-eth/glaux/pulls). See [CONTRIBUTING.md](../CONTRIBUTING.md) and [BUILDING.md](../BUILDING.md) for licence constraints, reproducible toolchain pins, the code-hash lock, and build/test commands.
