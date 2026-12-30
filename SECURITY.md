# Security Policy

This policy covers the glaux contracts, the reference tooling and `@glaux-eth/sdk` in this repository. The current release, its deployment records and its audit status are summarized in the [README status](README.md#status). The [k1 deployment manifest](deploy/glaux-k1-testnet-candidate.json) records the frozen `v0.6.0` core (`d7dfcb46`, `canonical: false`), deployed on 2026-12-17 across four Tier 1 Sepolia testnets (Ethereum, Arbitrum, Base and OP Sepolia), following the earlier 2026-12-10 `v0.4.0` broadcasts on three networks. The [k2 manifest](deploy/glaux-k2-testnet-candidate.json) and [`codehash.lock`](codehash.lock) record the local `v0.15.0` candidate and its build pins.

## Supported versions

| Version | Contents | Supported for security reports |
|---|---|---|
| `v0.15.0` | Local, undeployed k2 core, opt-in `GlauxCoa7579Validator`, recovery-web two-key signing and capsule verification, and `@glaux-eth/sdk` `0.15.0` (npm `latest` and `alpha` still serve `0.12.0`). The live Sepolia baseline remains frozen at `v0.6.0` (k1). Both baselines are marked `canonical: false`. | Yes |
| `v0.14.0` | Frozen `v0.6.0` core on four Sepolia testnets (`canonical: false`), opt-in `GlauxDefiSessionValidator`, recovery-web custom chains and encrypted backup decryption, offline `pq-recovery` CLI, and `@glaux-eth/sdk` `0.14.0` | Yes |
| `v0.13.0` | Frozen `v0.6.0` core on four Sepolia testnets (`canonical: false`), opt-in `StarkBatchAggregatorV2`, `GlauxActivation`, `GlauxStagioniEscrow`, experimental `GlauxCapabilityFragmentAccount`, `apps/recovery-web`, `coa-lint`, and `@glaux-eth/sdk` `0.13.0` | Yes |
| `v0.12.0` | Frozen `v0.6.0` core on four Sepolia testnets (`canonical: false`), release and qualification tooling, and `@glaux-eth/sdk` `0.12.0` on npm ([Testnet qualification checklist](docs/milestones.md#testnet-qualification-checklist)) | Yes |
| `v0.11.0` | Frozen `v0.6.0` core plus opt-in `GlauxCoreReplacementV2`, `GlauxClassicalPolicyValidator`, L1 state-root oracles, relayable EIP-8151 vouches, and `@glaux-eth/sdk` `0.11.0` | Yes |
| `v0.10.0` | Frozen `v0.6.0` core plus experimental `Poseidon2DeepFriBatchVerifier`, immutable `SCHEME_ID` aggregators, draft EIP-7851/EIP-8151 EOA migration contracts, and `@glaux-eth/sdk` `0.10.0` | Yes |
| `v0.9.0` | Frozen `v0.6.0` core plus expanded opt-in `src/modules/` (classical policy, keystore anchor/adapter, STARK daily validator, account-facts lenses, hardened PQ modules) and `@glaux-eth/sdk` `0.9.0` | Yes |
| `v0.8.0` | Frozen `v0.6.0` core plus opt-in `Glaux7579Adapter` `1.1.0`, `StarkBatchAggregator`, `GlauxPqDailyModule`, `GlauxPqPolicyModule`, and `@glaux-eth/sdk` `0.8.0` | Yes |
| `v0.7.0` | Frozen `v0.6.0` core plus `@glaux-eth/sdk` `0.7.0`, EntryPoint `v0.8`/`v0.9` helpers, `GlauxVault`, recovery proof verifier, and third-party ERC-7579 interop matrix | Yes |
| `v0.6.0` | Frozen pre-canonical contract baseline (`d7dfcb46`) live on four Sepolia testnets with native PQ birth, opt-in module configuration, and static ERC-1271 relay | Yes |
| `v0.5.0` | Historical pre-canonical candidate with the PQ-only core upgrade channel | No (superseded by `v0.6.0` and later) |
| `v0.4.0` | Historical candidate deployed on three Sepolia testnets on 2026-12-10 | No (superseded by `v0.6.0` and later) |
| `v0.3.0` | Superseded pre-canonical reference build (`O(1)` update memory, branch coverage gate, ERC-6492 E2E, testnet manifest/qualifier) | No (superseded by `v0.4.0`) |
| `v0.2.0` | Superseded pre-canonical reference build (`Discover` event, readable `kind = 4` typed data, `MODE_PQ` forwarding, EIP-7702 module guard) | No (superseded by `v0.4.0`) |
| `v0.1.0`–`v0.1.2` | Superseded initial reference builds (local test bench only) | No (superseded by `v0.4.0`) |
| Earlier snapshots or branches | Pre-release development | No |

## Reporting a vulnerability

Do not open a public GitHub issue, discussion, or pull request for an undisclosed vulnerability.

Report security issues through one of these channels:

1. **GitHub private vulnerability reporting (preferred):** [github.com/glaux-eth/glaux/security/advisories/new](https://github.com/glaux-eth/glaux/security/advisories/new)
2. **Email:** [glaux-eth@protonmail.com](mailto:glaux-eth@protonmail.com)

## What to include

Provide enough detail to reproduce the issue directly:

- Release tag or commit hash, affected contract or component, and target network or local test environment.
- Clear description of the vulnerability, the violated property, and its impact.
- Minimal reproduction steps, a failing Foundry test, or the exact calldata and state trace.
- Any suggested fix or mitigation, if you have one.

Do not send private keys or sensitive credentials.

## Scope

### In scope

- The immutable core contracts (`GlauxAccount`, `GlauxCold`, `GlauxChecks`), the entry contract (`GlauxEntry`), the optional repository modules in `src/modules/` (`Glaux7579Adapter`, `FalconSessionValidator`, `StarkBatchAggregator`, `StarkBatchAggregatorV2`, `GlauxPqDailyModule`, `GlauxPqPolicyModule`, `GlauxClassicalPolicyModule`, `GlauxClassicalPolicyValidator`, `GlauxKeystoreAnchor`, `GlauxL2KeystoreAdapter`, `GlauxL1Header`, `GlauxOpStackL1StateRootOracle`, `GlauxArbitrumL1StateRootOracle`, `GlauxArbitrumL1BlockHashPusher`, `GlauxStarkDailyValidator`, `TransparentFriBatchVerifier`, [`Poseidon2DeepFriBatchVerifier.sol`](src/modules/Poseidon2DeepFriBatchVerifier.sol), `GlauxPqAccountFactsLens`, `GlauxPqAccountFactsShim`, `GlauxPqAccountFactsAdapter`, `Glaux7851Shell`, `Glaux7851Migration`, `Glaux8151VouchModule`, `Glaux7851AccountFactsLens`, `GlauxStagioniEscrow`, `GlauxCapabilityFragmentAccount`, `GlauxCalendarShrincsVerifier`, `GlauxLeanSphincs160Verifier`, `GlauxDefiSessionValidator`, `GlauxCoa7579Validator`), the module activation guard [`src/lib/GlauxActivation.sol`](src/lib/GlauxActivation.sol), the opt-in upgrade target [`src/upgrades/GlauxCoreReplacementV2.sol`](src/upgrades/GlauxCoreReplacementV2.sol), and the deterministic deployment and initialization paths ([Specification §5.1](docs/spec/spec-part-02.md#51-components-and-addresses), [§5.8](docs/spec/spec-part-02.md#58-atomic-creation-with-full-proofs), [§5.10](docs/spec/spec-part-02.md#510-dispatch-and-standard-interfaces)).
- The signature verifiers (`GlauxSlhVerifier`, `P256Verifier`), compact encoding grammar, signing domains, configuration commitment, post-quantum reserve governance, native `n = 0` PQ-only birth, classical module installation (`OP_SET_MODULE = 5`), and MIGRA migration paths ([Specification §5.2](docs/spec/spec-part-02.md#52-key-types)–[§5.7](docs/spec/spec-part-02.md#57-signature-domains), [§6.1](docs/spec/spec-part-02.md#61-reserve-at-creation)–[§6.7](docs/spec/spec-part-02.md#67-consequences-of-broken-curves), [§7.1](docs/spec/spec-part-03.md#71-native-spending)–[§7.10](docs/spec/spec-part-03.md#710-errors-and-events)).
- The user-controlled upgrade channel ([Specification §8](docs/spec/spec-part-03.md#8-code-upgrades)), including `SEL_UPGRADE`, PQ-only authorization by two distinct current reserve keys, the `MODE_PQ | UPGRADED` frame invariants, and the static ERC-1271 relay.
- The [experimental Poseidon2 preimage STARK](docs/poseidon2-deep-fri.md) and its proof codecs. Openings can expose the witness. This verifier does not check SLH-DSA signatures. Never use it alone for authorization.
- The OP Stack and Arbitrum L1 state root oracles, including header decoding, retryable sender authentication, L1 enrollment against live clones and mirror freshness. Durable consumption depends on destination L2 finality under the qualified rollup's derivation rules. [Keystore trust and finality](docs/l1-l2-keystore-proofs.md#5-what-proves-ethereum-finality)
- The security-critical `@glaux-eth/sdk` components for independent intent verification, anti-equivocation journaling, post-quantum seed custody, recovery, vault orchestration, EOA migration, preflight guards, sponsored sweeps, classical policy, L1→L2 keystore proofs, account-facts introspection, post-quantum daily, policy, and STARK batch commitments, the viem adapter, EIP-5792 call-bundle storage, EIP-8141 helpers, custody and policy-rotation linting, inheritance escrow, capability fragments, DeFi session keys, CoA rotation gates, log-free recovery capsules, offline `pq-recovery` CLI, PQ seed derivation, WebAuthn PQC COSE parsing, and ENSIP-5 discovery. [`sdk/src/classicalPolicy.ts`](sdk/src/classicalPolicy.ts), [`sdk/src/pqDaily.ts`](sdk/src/pqDaily.ts), [`sdk/src/pqPolicy.ts`](sdk/src/pqPolicy.ts), [`sdk/src/starkBatch.ts`](sdk/src/starkBatch.ts), [`sdk/src/starkDeepFri.ts`](sdk/src/starkDeepFri.ts), [`sdk/src/starkDailyValidator.ts`](sdk/src/starkDailyValidator.ts), [`sdk/src/l1L2Keystore.ts`](sdk/src/l1L2Keystore.ts), [`sdk/src/pqAccountFacts.ts`](sdk/src/pqAccountFacts.ts), [`sdk/src/preflightGuards.ts`](sdk/src/preflightGuards.ts), [`sdk/src/sponsoredSweep.ts`](sdk/src/sponsoredSweep.ts), [`sdk/src/intent/verifier.ts`](sdk/src/intent/verifier.ts), [`sdk/src/journal.ts`](sdk/src/journal.ts), [`sdk/src/node/fileJournal.ts`](sdk/src/node/fileJournal.ts), [`sdk/src/node/fileCapsuleStore.ts`](sdk/src/node/fileCapsuleStore.ts), [`sdk/src/signers/pqCustody.ts`](sdk/src/signers/pqCustody.ts), [`sdk/src/recovery/`](sdk/src/recovery/), [`sdk/src/vault.ts`](sdk/src/vault.ts), [`sdk/src/migration.ts`](sdk/src/migration.ts), [`sdk/src/stealth.ts`](sdk/src/stealth.ts), [`sdk/src/viem/`](sdk/src/viem/), [`sdk/src/node/fileEip5792Store.ts`](sdk/src/node/fileEip5792Store.ts), [`sdk/src/eip8141.ts`](sdk/src/eip8141.ts), [`sdk/src/coaLint.ts`](sdk/src/coaLint.ts), [`sdk/src/coaGate.ts`](sdk/src/coaGate.ts), [`sdk/src/stagioni.ts`](sdk/src/stagioni.ts), [`sdk/src/capabilityFragments.ts`](sdk/src/capabilityFragments.ts), [`sdk/src/defiSession.ts`](sdk/src/defiSession.ts), [`sdk/src/pqSeed.ts`](sdk/src/pqSeed.ts), [`sdk/src/webauthnPqcCose.ts`](sdk/src/webauthnPqcCose.ts), [`sdk/src/ensipPqDiscovery.ts`](sdk/src/ensipPqDiscovery.ts), [`sdk/src/cli/pqRecovery.ts`](sdk/src/cli/pqRecovery.ts)
- The zero-server recovery page includes recovery-data decoding, `GlauxEntry` calldata planning (including `MIGRA`), in-page two-key signing, the write-before-sign journal, offline JSON and QR handoff, `glaux.recovery-capsule.v1` (`GLXC`) validation, dual-RPC freshness checks, and RPC and browser-wallet handling. [Recovery page](apps/recovery-web/README.md)
- Reproducible build integrity, code-hash lock checks, and reference verification code in this repository.

### Out of scope and declared limits

The following items are known declared limits or outside the scope of this repository (see [docs/threat-model.md](docs/threat-model.md) and [docs/milestones.md](docs/milestones.md)):

- Classical signature compromise on a hybrid account before MIGRA: ordinary spending uses classical signatures until MIGRA is delivered on a network, and whoever breaks those classical signatures first can spend. There is no automatic alarm. A native `n = 0` account has no classical keys and is outside this limit.
- Compromise of two classical keys, loss of too many keys for the 2-key threshold, or equivocation across networks. Equivocation includes signing conflicting configuration changes at the same change counter, conflicting reserve certificates or conflicting MIGRA authorizations for the same post-quantum root, conflicting scheme changes for the same post-quantum root and module epoch, or conflicting core replacements at the same core upgrade epoch.
- Hostile or pruned RPC nodes, loss of off-chain creation artifacts or undelivered signed changes, faulty network P-256 precompiles, or replay across distinct networks that reuse the same chain ID.
- Open assurance work already tracked in [docs/milestones.md](docs/milestones.md), including formal post-quantum proofs (QROM analysis) and the open quorum-independence question for correlated or third-party-supplied keys.
- External wallet applications, hardware devices, relayers, bundlers, and paymasters. Two of eight hardware qualification matrix rows (both Safari passkey rows) are founder-verified for WebAuthn only; the other six rows remain untested ([docs/device-testing.md](docs/device-testing.md)). Broader device compatibility, prompt counts, RP ID survival, and runtime ERC-4337 bundler acceptance remain unverified.

## Response process

Reports are triaged manually by the repository owner. This project does not publish guaranteed response or resolution timelines.

When a report arrives, the maintainer reviews the reproduction against the specification and current code, develops and verifies a fix when confirmed, and coordinates public disclosure after a fix or advisory is ready.

## Audit status and mainnet policy

No external security audit or red-team review has been performed on any glaux release, module or SDK version. Both an external audit and a red-team review are planned and seeking funding, with no fixed dates. A software-signer multi-testnet recovery demonstration across Ethereum Sepolia and Arbitrum Sepolia is published in [docs/proofs/issue-46/](docs/proofs/issue-46/README.md); physical devices, additional networks, live pruned-RPC scans, and `MIGRA` with post-migration spending remain open. No network is qualified and no canonical deployment exists. Until the assurance and qualification milestones in [docs/milestones.md](docs/milestones.md) are complete, do not use glaux to hold real funds on mainnet or any other network.

## Bug bounty

No bug bounty program exists.
