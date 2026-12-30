# Changelog

All notable changes to glaux are documented in this file.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.15.0] - 2026-12-30

**Pre-canonical testnet reference release.** The live deployment baseline on four Sepolia testnets remains the frozen `v0.6.0` [k1 core](deploy/glaux-k1-testnet-candidate.json) (`canonical: false`). This release introduces the local, undeployed [k2 core candidate](deploy/glaux-k2-testnet-candidate.json) with `GlauxSlhVerifier.sol` unchanged (`canonical: false`). Opt-in contracts under `src/modules/` are unaudited, disabled by default, and intended for local test benches only. [Release status](README.md#status)

### Added

- **Core cut k2 candidate (#185).** Adds the `0xef01` delegation guard in `admissible()`, removes the unused `checkCommitment` argument, applies `INIT_POLICY_SLOT` confinement to V2, removes narrowing `uint40`/`uint32` casts, adds a `bumpNonce` overflow guard, and refreshes [`codehash.lock`](codehash.lock) (49/49 Prague and Osaka match in the #185 build; the `v0.15.0` release lock contains 50 entries; zero diff on frozen `GlauxSlhVerifier.sol`).
- **Two-key signing and recovery capsules in the recovery app (#186).** [`apps/recovery-web/`](apps/recovery-web/README.md) supports two-key signing for key replacement and spend flows with wallet EIP-712 accounts and passkeys, JSON or QR-frame handoff to a second device, offline `MIGRA`/exit planning, dual-RPC freshness checks, and `GLXC` recovery capsule verification matching `@glaux-eth/sdk`. The offline packager includes the new modules.
- **SDK helpers for migrated accounts (#200).** Added five TypeScript helpers in [`sdk/src/policy.ts`](sdk/src/policy.ts) (re-exported from [`sdk/src/index.ts`](sdk/src/index.ts)) matching `GlauxActivation` and ERC-7579 v2 policy and namespace encoding in `Glaux7579Adapter` for accounts migrated via `MIGRA` or EIP-7851 `0xef01`.
- **Seeded fuzz workflow (#184).** Added [`.github/workflows/fuzz-assurance.yml`](.github/workflows/fuzz-assurance.yml) to run pinned Forge fuzz and invariant tests across Prague and Osaka on pushes to `main` and release tags, nightly, and on demand, retaining reports and counterexamples.
- **Opt-in CoA ERC-7579 validator and device qualification updates (#218).** Added `GlauxCoa7579Validator` with a `uint96 maxOpFeeWei` fee cap (bringing [`codehash.lock`](codehash.lock) to 50 entries, `GlauxSize` to 44 checks, and the mutation catalog to 153 targets), recorded Safari passkey `founder-verified` device reports (#26), enforced post-`MIGRA` snapshot `update_nonce` freeze in Python `descriptor.py`, and aligned [`docs/sdk.md`](docs/sdk.md) and [`sdk/README.md`](sdk/README.md).

### Changed

- **k1/k2 baseline documentation and guards (#207, #210, #211, #212, #213, #214).** Distinguished the live `v0.6.0` k1 Sepolia deployment from the local `v0.15.0` k2 candidate across public documentation, [`docs/overview.md`](docs/overview.md), and SDK examples, corrected the `GlauxAccount` k2 runtime size to `22,948 B` in [`docs/assurance-status.md`](docs/assurance-status.md), aligned SDK npm live status and attribution disclosures, and added `STALE_K1_SCOPE` checks in `check_docs_consistency.py`.
- **SDK and specification documentation (#187, #199, #202).** Completed the `v0.14.0` API reference in [`docs/sdk.md`](docs/sdk.md) and [`sdk/README.md`](sdk/README.md), aligned ERC-7579 v2 preimages, `GlauxActivation`, dispatch order, and the EIP-7851 caveat under `docs/spec/`, and refreshed cross-document freshness claims, `#47` `verificationGasLimit` figures, and mutation campaign history.
- **Companion `pq-stark-prover v1.2.0` sync (#189).** Updated references across `README.md`, `docs/evidence.md`, [`docs/post-quantum.md`](docs/post-quantum.md), `docs/pq-aa-matrix.md`, and `docs/pq-stark-aggregator-spec.md` for `pq-stark-prover v1.2.0`, including the `QuorumFp4WindowEval` rewrite (`22,464 B`, `-355,947` execution gas at `C64` and `-356,526` at `C128` compared with `v1.1.0`).
- **k2 manifest support in Python tooling (#208, #216).** Sized deployment probes from the manifest in `qualify_network.py`, accepted local PQ-AA release manifests in `pq_aa_matrix`, and added `v0.15.0` k2 manifest support alongside the `v0.6.0` k1 baseline in `collect_cost_receipts.py` and `compare_glaux_safe_eoa.py`.
- **CI workflows and verification gates (#195, #197, #205, `90864ff5`).** Configured [`.github/workflows/ci.yml`](.github/workflows/ci.yml) to cancel superseded pull request runs and raised the `CI/solidity` timeout from 60 to 90 minutes. Hardened compiler pin, public licence, gitleaks allowlist, README strict Osaka size-test count, classical validation CFG, and seeded fuzz minimum/no-skip checks.

### Fixed

- **EIP-7851 migration detection (#194).** Updated `GlauxActivation.migrated()` to recognize the two-byte `0xef01` delegation indicator prefix for accounts in post-quantum mode with `ROTATED` clear, refreshing `codehash.lock` for `Glaux7579Adapter`, `GlauxPqDailyModule`, and `GlauxPqPolicyModule` with no changes to the six core contracts.
- **Recovery, backup, and SDK hardening (#188, #190, #192, #196, #209, #215).** Replaced an ASCII character-range regex in `sdk/src/recovery/descriptor.ts` with an explicit `charCode` check to close a CodeQL finding. Hardened EntryPoint calldata decoding, `n=0` UserOperation birth suffix rejection, legacy `MIGRA` event decoding, file-descriptor reads, and viem adapter/bundler fee bounds. Enforced same-chain recovery capsule monotonicity, prevented error masking in `apps/recovery-web/lib/rpc.js`, blocked unsafe `sign-update` states, unpinned implementations, and non-canonical test-candidate manifests in the recovery CLI, and added block-hash reorg guards during discovery. Restored cross-client NFKD, original-spelling, and NFC PBKDF2 passphrase compatibility in `apps/recovery-web/lib/backup.js`, while new backups in the SDK use the NFKD form and must pass the passphrase policy unless `allowWeakPassphrase` is set (existing backups are not held to these rules), and documented fourth-key `ADD`/`REMOVE` operations.
- **Oracle, testnet, journal, and packager hardening (#193, #197, #198, `90864ff5`).** Rejected zero-residue digests in direct oracle verification helpers and aligned `OP_SET_MODULE` write order. Required `--chain-id` on testnet broadcast, preserved partial transaction hashes, and scaled the block gas floor. Hardened `journal.py` lockfile opening with `O_NOFOLLOW` and `S_ISREG`, and switched `package_recovery_web.py` archive and manifest writes to atomic same-directory temporary files.
- **Offline recovery app, device-probe, and SDK hardening (#217).** Kept deployment checks and transaction planning in the offline recovery web app pinned to the `v0.6.0` `k1` runtimes, bound the `k2` clone init hash to protocol `0.15.0` in offline capsule checks for SDK parity, enforced offline post-`MIGRA` snapshot `update_nonce` freeze in both `apps/recovery-web` and `@glaux-eth/sdk`, and hardened `LIBRARY`/CSP/`srcdoc` packaging. Hardened WebAuthn verification in `device-probe`. Added `--version`/`-V` CLI support, monotonic EIP-5792 polling, viem adapter/bundler hardening, recovery backup/fanout/capsule/file-journal store fixes, `pq-recovery` CLI hardening, and receipt bounds for `preflightGuards`/`sponsoredSweep`.

### Verification

- **Module and core test hardening (#203, #204).** Expanded Foundry coverage and assertions across `Glaux7579Adapter`, `FalconSessionValidator`, OP oracle, EIP-7851 preseed, `GlauxCoreReplacementV2`, `GlauxCoreReplacementV2Preseed`, `GlauxClassicalPolicyValidatorSecurity`, `GlauxPqDailyModule`, `StarkBatchAggregator`, and `SrcBranchCoverage` (including unoptimized coverage compilation fixes) with no changes to `src/`.

## [0.14.0] - 2026-12-27

**Pre-canonical testnet reference release.** The six-contract core stays frozen at `v0.6.0` (`d7dfcb46`, `canonical: false`) on four Sepolia testnets. All opt-in contracts under `src/modules/` remain unaudited, off by default, and for local test benches only. The `v0.14.0` repository tag included `@glaux-eth/sdk` `0.14.0`. At the time of that release, npm served `0.12.0`. [Release status](README.md#status)

### Added

- **Opt-in DeFi session keys (#171).** Added the unaudited [`GlauxDefiSessionValidator`](src/modules/GlauxDefiSessionValidator.sol), an ERC-7579 validator and hook for `Glaux7579Adapter`, with TypeScript helpers ([`sdk/src/defiSession.ts`](sdk/src/defiSession.ts)) and a [guide](docs/defi-sessions.md). Each `secp256k1` session has a `(target, selector)` allowlist, a validity window, a per-call ETH cap, a lifetime ETH cap that includes maximum self-funded UserOperation fees, and a lifetime call cap. A configured guardian address can freeze all sessions with a regular transaction. Call arguments, recipients and ERC-20 amounts are not restricted. [`codehash.lock`](codehash.lock) now pins 49 entries (all `canonical: false`).
- **Custom chains and offline multichain catch-up in the recovery app (#166).** Checks `eth_chainId` before any other RPC read and verifies all six pinned runtimes before reading account state on a custom chain, redacting RPC URL credentials in displayed endpoints and exported bundles. A new panel compares exported event logs, bundles and recovery descriptors across chains, reports gaps and conflicts, and builds ordered `initialize`, update, PQ certificate and `MIGRA` transactions for lagging chains. [Recovery web app](apps/recovery-web/README.md)
- **Encrypted backup decryption and merged descriptor export in the recovery app (#176).** Decrypts `glaux.encrypted-backup.v1` backups in-page via WebCrypto (`PBKDF2-SHA256` and `AES-256-GCM` with account-bound AAD) without external dependencies or relaxing `default-src 'none'`, and exports a canonical merged recovery descriptor across multiple scans or backups while refusing gaps, conflicts and inconsistent logs.
- **Deterministic offline recovery-web packager (#180).** Added [`scripts/tools/package_recovery_web.py`](scripts/tools/package_recovery_web.py) and regression tests to build and verify a reproducible offline archive of `apps/recovery-web/` (including `LICENSE`, dynamic `lib/*.js` discovery, strict external-resource refusal, deterministic gzip/tar framing, and duplicate-key-free manifest checks).
- **Offline `pq-recovery` SDK CLI (#177).** Added `glaux-sdk pq-recovery` (`plan`, `pq-cert`, `migra`, `pq-spend`) in [`sdk/src/cli/pqRecovery.ts`](sdk/src/cli/pqRecovery.ts) with strict JSON validation, `--digest-only` and air-gapped partial signing, key loading only via `--sk-env*` or private fd-checked `--sk-file*` options (key buffers are cleared after use), decoded `pq-spend` calls in the output, and fail-closed write-before-sign anti-equivocation journals, required for signing unless `--unsafe-no-journal` is passed. The command does not prompt before signing: review the decoded calls with `--digest-only` first.
- **Opt-in early-`MIGRA` planning in Python CLI (#178).** Added `--include-migra` to `scripts/recovery/cli.py` `plan-exit` and `migra=` to `scripts/recovery/signers.py` `build_catchup_transactions`, emitting only classical updates through the last pending `OP_INIT_RESERVE`, partitioning PQ certificates across pre-`MIGRA`, bundled-in-`MIGRA`, and post-`MIGRA` steps, sharing a transaction with birth when safe, and enforcing the 131,072-byte calldata cap. `MIGRA` remains opt-in by default; `plan-exit` always reports `skipped_update_nonces` and `migra_included`, covering both updates superseded by `--include-migra` on classical copies and closed classical updates skipped on copies already in `MODE_PQ`.
- **Offline CoA rotation gate SDK module (#181).** Added [`sdk/src/coaGate.ts`](sdk/src/coaGate.ts) with the binary policy codec, truth-table coalition evaluator, SAFETY/LOSS/BLOCKING comparison with ascending-domain witness tie-breaking, and a calldata encoder for the `checkSmallPolicy` and `checkSmallPolicyExact` verifier calls. This repository includes no on-chain contract that implements them.
- **Log-free recovery capsule and `FileCapsuleStore` (#182).** Added [offline capsule verification and live freshness checks](sdk/src/recovery/capsule.ts) using EIP-1898 block-pinned code and storage reads (`STATE_SLOT`, `PQ_ROOT_SLOT`, and module slots when needed). `RecoveryCapsuleGuard` rejects conflicting or stale capsule lineages against a stored head with typed errors. The Node.js [`FileCapsuleStore`](sdk/src/node/fileCapsuleStore.ts) uses atomic replacement and an exclusive writer lock in a private directory on a local filesystem, and rejects symbolic links at the store file path.
- **WebAuthn L3 / RFC 9964 PQC COSE parser (#173).** Added browser+Node [`sdk/src/webauthnPqcCose.ts`](sdk/src/webauthnPqcCose.ts) and matching Python reference [`scripts/tools/webauthn_pqc_cose.py`](scripts/tools/webauthn_pqc_cose.py) for `ML-DSA-44/65/87` AKP and ES256 (`EIP-7951` `0x100`) CBOR/COSE/`authenticatorData` parsing, DER normalization, and RFC 9881 SPKI wrapping.
- **ENSIP-5 post-quantum discovery (#174).** Added browser+Node [`sdk/src/ensipPqDiscovery.ts`](sdk/src/ensipPqDiscovery.ts) and matching Python reference [`scripts/tools/ensip_pq_discovery.py`](scripts/tools/ensip_pq_discovery.py) for non-authoritative `pq.*` text-record validation, authenticated single-blob CCIP-Read envelopes, and mandatory fail-closed on-chain cross-checking.
- **Offline PQ seed derivation (`glaux-pq-seed-v1`) (#175).** Added browser+Node [`sdk/src/pqSeed.ts`](sdk/src/pqSeed.ts) and matching Python reference [`scripts/tools/glaux_pq_seed.py`](scripts/tools/glaux_pq_seed.py) for deterministic 256-bit BIP-39 / SLIP-0039 derivation (`SLH-DSA-SHA2-128s`, `ML-DSA-65`, `leanSPHINCS-160`), split `/sk` vs `/pk` HKDF labels, pinned Unicode 15.0 passphrase checks, hardened gap-limit scanning, and best-effort buffer zeroization.
- **Hardware qualification records (#164, #26).** The [device probe](docs/device-probe/README.md) exports a `glaux-device-qualification/1` record, and [`scripts/tools/verify_device_probe.py`](scripts/tools/verify_device_probe.py) validates it and renders a [hardware matrix](docs/device-testing.md#hardware-qualification-matrix) row. The renderer defaults to `untested` and requires an explicit reviewer status and passing proofs for verified rows.

### Changed

- **SDK npm publish metadata and README (#165).** Removed `"tag": "alpha"` from `sdk/package.json` `publishConfig`, added `bugs.email` (`glaux-eth@protonmail.com`), documented `eip8141` helpers in `sdk/README.md`, and pinned package metadata in `sdk/test/package-bin.test.ts`.
- **Retired companion links (#172).** Removed dead public links to the retired `pq-compact-module` archive from the documentation. The archive is private and has no public URL.

### Fixed

- **Eager-`MIGRA` fanout ordering parity (#179).** Aligned `planMultichainFanout` in [`sdk/src/recovery/fanout.ts`](sdk/src/recovery/fanout.ts) with `apps/recovery-web/lib/planner.js` and `scripts/recovery/signers.py` when `eagerMigra: true` or `migraCalldata` is provided, keeping only classical updates through the last `INIT_RESERVE` needed for `MIGRA`'s starting PQ epoch and placing PQ certificates cleanly across pre-`MIGRA`, bundled-in-`MIGRA`, and post-`MIGRA` steps.
- **Bundler probe OOG classification and exit codes (#167).** `scripts/bundler/probe_bundler.py` separates EntryPoint v0.7 gas errors, including paymaster validation gas (`AA36`) and insufficient bundle gas (`AA95`), from signature errors such as `AA24`. It distinguishes CLI exit codes (`0` ok, `1` rejection, `2` usage/input, `3` network/RPC) and redacts RPC URL credentials in diagnostics. [Bundler probe](docs/bundler-and-erc6492.md)
- **P-256 low-`s` signature identity normalization (#168, #166).** Normalized P-256/WebAuthn signatures to canonical low-`s` when comparing `signedIdentity` and merging equivalent birth proofs in `sdk/src/recovery/descriptor.ts`, `apps/recovery-web/lib/codec.js`, and `apps/recovery-web/lib/multichain.js`, preventing false equivocation from third-party `n - s` relays.
- **Testnet tooling RPC validation, redaction, and path safety (#169).** Hardened `scripts/testnet/deploy_dag.py`, `scripts/testnet/qualify_network.py`, `scripts/testnet/collect_cost_receipts.py`, and `scripts/testnet/manifest.py` with strict RPC URL validation, credential and error redaction, and safe output-path checks.
- **Reordered PQ certificates and recovery CLI hardening (#170).** Handled out-of-order post-quantum certificate delivery when replaying descriptors against live chain state (`scripts/recovery/chain.py`), stopped echoing signer environment-variable names on error, validated RPC URLs before transport, and checked read-only SDK journals before reserving a recovery journal slot (`scripts/recovery/cli.py`, `scripts/recovery/signers.py`, `scripts/recovery/descriptor.py`).

## [0.13.0] - 2026-12-24

**Pre-canonical testnet reference release.** The six-contract core stays frozen at `v0.6.0` (`d7dfcb46`, `canonical: false`) on four Sepolia testnets. All opt-in contracts under `src/modules/` remain unaudited, off by default, and for local test benches only. The `v0.13.0` repository tag included `@glaux-eth/sdk` `0.13.0`. At the time of that release, npm served `0.12.0`. [Release status](README.md#status)

### Added

- **Opt-in capability fragments (#160).** Added the experimental [`GlauxCapabilityFragmentAccount`](src/modules/GlauxCapabilityFragmentAccount.sol) transfer-only spending-class account pairing a `Calendar-SHRINCS` fast path with a stateless `leanSPHINCS-160` fallback, plus [SDK helpers](sdk/src/capabilityFragments.ts) for transfers and guardian rotations. [`codehash.lock`](codehash.lock) now pins 48 entries (all `canonical: false`).
- **Stagioni inheritance escrow (#159).** Added the opt-in [`GlauxStagioniEscrow`](src/modules/GlauxStagioniEscrow.sol) contract for time-locked ETH and ERC-20 tranches, with SDK helpers for commitments and calldata that refuse zero salts and unopenable terms.
- **Opt-in STARK batch aggregator v2 (#148).** Added [`src/modules/StarkBatchAggregatorV2.sol`](src/modules/StarkBatchAggregatorV2.sol) with `glaux.stark.op.v2` wire parity.
- **Physical custody and policy linter (#158).** Added [`sdk/src/coaLint.ts`](sdk/src/coaLint.ts) to audit physical custody layouts and weighted policy rotations offline, and `auditCustodyGeometry` in the [survival simulator](docs/survival-simulator/simulator.js).
- **Zero-server static browser recovery app (#149, #162).** Added [`apps/recovery-web/`](apps/recovery-web/README.md) for offline account inspection, event history scanning, and catch-up calldata planning, including post-quantum reserve certificates and `MIGRA` ordering from recovery descriptors.
- **SDK adapters, storage, and EIP-8141 helpers (#150, #152).** Added the `@glaux-eth/sdk/viem` subpath adapter, `FileEip5792Store` in `@glaux-eth/sdk/node`, and EIP-8141 Keystore-backed `DEFAULT_ACCOUNT` helpers in `@glaux-eth/sdk` `0.13.0`.
- **Pre-MIGRA activation guard (#156).** Added [`GlauxActivation`](src/lib/GlauxActivation.sol) and V2 singleton registration guards to block pre-`MIGRA` storage pre-seeding and bind module activation to account and chain.
- **Published live testnet evidence (#137, #138, #139).** Published the [Issue #46](docs/proofs/issue-46/README.md) multi-testnet recovery bundle (software signers across Ethereum Sepolia and Arbitrum Sepolia) and the [Issue #47](docs/proofs/issue-47/live-v060-matrix.md) read-only four-Sepolia bundler and deployless ERC-6492 probe bundle.
- **Testnet and Hegotá preparation tooling (#140, #141, #145, #146).** Added `hegota-devnet-1` migration preparation and read-only live RPC proof-capture tooling, the four-chain cost receipt collector for Issue #3, and `PUSH0`/`MCOPY`, SHA-256, `block_gas_limit`, and `--strict-p256` network qualification probes.

### Changed

- **ERC-7562 OP-011 compliance and cross-chain P-256 CREATE2 parity (#151).** Aligned opt-in modules and SDK helpers for ERC-7562 `OP-011` compliance and cross-chain P-256 `CREATE2` parity.
- **SDK npm publication and packaging (#143, #150).** Published `@glaux-eth/sdk` `0.12.0` on npm (`npm install @glaux-eth/sdk`, `latest` and `alpha` dist-tags; initially published under `alpha` on 2026-12-21 and promoted to `latest` on 2026-12-22), and normalized the `glaux-sdk` bin path in `sdk/package.json`.
- **Documentation, assurance split, and EIP-8565 alignment (#135, #136, #142, #144, #147, #153, #154, #155, #157, #161).** Added [`docs/assurance-status.md`](docs/assurance-status.md), restructured `README.md` around smartphone-first self-custody and live proofs, deduplicated guides, re-measured isolated `v0.6.0` Chain B recovery gas in [`docs/comparison.md`](docs/comparison.md) and [`docs/e8-comparative-fixtures.md`](docs/e8-comparative-fixtures.md), noted removal of the EIP-8151 `TSTORE` vouch slot pending EIP-8565 `VOUCH` alignment, added CI documentation guards, and synced companion `pq-stark-prover` references to `v0.8.0`.

## [0.12.0] - 2026-12-18

**Pre-canonical testnet reference release.** The six-contract core stays frozen at `v0.6.0` (`d7dfcb46`). Ethereum, Arbitrum, Base and OP Sepolia share the six CREATE2 addresses and are recorded with `canonical: false`. An independent audit and full network qualification remain pending. [Release status](README.md#status)

### SDK

- Add ERC-8441 stealth meta-address retirement and Scheme 3 parity coverage (#121). Check packed ML-KEM-768 key coefficients against the FIPS 203 bound when parsing or registering Scheme 3 keys (#132).
- Keep EIP-7708 native transfers out of token accounting and require the expected event layout in sweep receipt checks (#115, #127). Fail closed if an opened `FileJournalStore` disappears (#127). Add a fail-closed EIP-8141 Type 6 per-frame receipt verifier (#133).
- Add a self-contained, offline EOA-to-glaux sweep example and tests (#128). The SDK's planned npm channel is `alpha`. [SDK installation and release notes](docs/sdk.md)

### Testnet and operator tooling

- Document settled pre-canonical v1 decisions and test the ERC-777/ERC-1820 boundary (#111). Add self-service chain qualification and an idempotent CREATE2 DAG deployer (#112), and record the OP Sepolia deployment (#114).
- Add a zero-backend WebAuthn and chainless EIP-712 device probe, a hardware qualification matrix, and the Agent Pocket recovery recipe and simulator (#113, #117, #124).
- Add Glamsterdam cost-mode guidance, a pruned-RPC `Discover(slotHash)` benchmark, a read-only ERC-4337/ERC-6492 probe and a four-chain receipt cost comparator (#118, #119, #120, #122).
- Add nightly and on-demand seeded fuzzing (#123). Update the multichain recovery runbook and verify reserve proofs, pin trusted deployment manifests and redact RPC URLs from recovery proof output (#126, #129).
- Add the offline release-readiness verifier and PQ-AA matrix aggregator (#130, #131). The aggregator supersedes #125 and summarizes read-only estimates and signature verification. Admission and inclusion require live evidence. Refresh the four-Sepolia and external prover documentation (#116).

### Operator acceptance

- Pending live evidence covers [per-network cost measurements (#3)](https://github.com/glaux-eth/glaux/issues/3), [ERC-4337 bundler testing (#4)](https://github.com/glaux-eth/glaux/issues/4), [recovery (#46)](https://github.com/glaux-eth/glaux/issues/46) and [interoperability (#47)](https://github.com/glaux-eth/glaux/issues/47). [SDK npm publication (#5)](https://github.com/glaux-eth/glaux/issues/5) remains a publication-stage item. [Acceptance criteria](docs/milestones.md#testnet-qualification-checklist)

## [0.11.0] - 2026-12-16

**Unbroadcast reference release for testing.** The six-contract core and candidate manifest remain frozen at `v0.6.0` (`d7dfcb46`, `canonical: false`). The opt-in contracts are experimental and ship off by default. See the [release status](README.md#status) and [security policy](SECURITY.md).

### Added

- `GlauxClassicalPolicyValidator` serves as both ERC-7579 validator and hook inside `Glaux7579Adapter`. Validation uses neither `TIMESTAMP` nor `TSTORE`. Its runtime is `24,466 B` on Prague and Osaka.
- `GlauxCoreReplacementV2` provides an opt-in `SEL_UPGRADE` target with a pluggable `IPqCoreVerifier`. Its runtime is `17,989 B` on both profiles. CI checks the validation opcode trace at `-vvv`.
- `Glaux8151VouchModule` adds relayable EIP-8151 vouches (`vouch`, `isVouched`, `vouchAuthorizationHash`) alongside call-scoped `vouchAndCall`. `supportsInterface` advertises `IRelayableVouches`. Solidity and SDK tests consume all nine [EIP-7851 detector cases](test/vectors/eip7851/detector-cases.json).
- `GlauxOpStackL1StateRootOracle` and `GlauxArbitrumL1StateRootOracle` authenticate L1 roots through `GlauxL1Header`. Enrollment checks the runtime of a deployed L1 clone. An initialized clone must also match the birth opening, including its PQ mode and reserve root. `effectiveStateWithBlock` exposes the mirror checkpoint’s L1 block number. [Keystore proofs](docs/l1-l2-keystore-proofs.md#5-what-proves-ethereum-finality)
- `@glaux-eth/sdk` `0.11.0` adds stealth-receive calldata and sweep planning for ERC-5564, ERC-6538 and ERC-8441, validates ephemeral keys and distinguishes `0xef0100` from `0xef0101`. The multichain planner supports eager `migra` and `upgrade` delivery.
- The recovery CLI defaults to an account-scoped XDG journal and checks a separate SDK journal when given `--sdk-journal`. Node callers choose a `FileJournalStore` path and [explicitly check the recovery journal before signing](docs/sdk.md#cross-format-journal-checks). Both procedures reserve the intent before cross-checking. The file readers use `lstat` and require single-link files. With `--rpc`, the CLI rejects `SET_MODULE` code starting with `0xef01` or `0xef00`. Descriptor writes sync the parent directory with `fsync`. SDK `checkModuleCode` also rejects `SELFDESTRUCT`, `CALLCODE` and unpinned `DELEGATECALL`.

### Changed

- `TransparentFriBatchVerifier.verifyExperimentalProximityProof` and `Poseidon2DeepFriBatchVerifier.verifyExperimentalPreimageProof` use selectors distinct from `IStarkBatchVerifier.verifyProof` (`0x48203b07`). Repeating a valid registered header in `StarkBatchAggregator.submitBatch` returns its hash without a second proof check or event.
- `GlauxClassicalPolicyModule` (`16,774 B`) separates guardian and operator cancellation fee rings. `GlauxPqPolicyModule` (`14,003 B`) keeps cancellation fees separate from spending fees. In both modules, `emergencyFreeze` takes effect during validation and bypasses all fee rings.
- `Glaux7851AccountFactsLens` probes `state()` and `module()` on `0xef0101` accounts and returns `NotStated` for upgraded, unanchored or untrusted-module shells.
- [`glaux-eth/pq-stark-prover v0.3.0`](https://github.com/glaux-eth/pq-stark-prover/releases/tag/v0.3.0) ran an unaudited, verification-only demo of 128 FIPS 205 `SLH-DSA-SHA2-128s` signatures in one recursive STARK at Ethereum Mainnet block `26640928`. The [transaction](docs/post-quantum.md#transparent-stark-prover-and-verifier) used `4,899,342` gas (`38,277` per signature), including `3,097,972` for `verifyProof`, and measured `105,842 B` RLP. Etherscan verified `SlhRecursiveBatchVerifier` at [`0xF54f7a39d4851849eb87039f0E59B0539dC6C7b9`](https://etherscan.io/address/0xF54f7a39d4851849eb87039f0E59B0539dC6C7b9#code).

### Verification

- Prague LCOV covered 1,217/1,217 branches (100.00%) across all 31 executable `src/` files. All 4,185 coverage tests passed. Prague and Osaka bytecode matched for 41/41 lock entries. Strict Osaka `GlauxSize` passed 39/39. The mutation catalog contains 83 mutants across 19 module sources. [Release evidence](docs/evidence.md#v0110-module-and-client-evidence)
- SDK typechecking and builds passed, with 1,098 tests passing across 71 suites. [SDK verification](docs/sdk.md#development)

## [0.10.0] - 2026-12-15

**Reference release for testing.** The six-contract audit baseline and candidate manifest are frozen at `v0.6.0` (`d7dfcb46`, `canonical: false`). The new opt-in contracts are experimental R&D outside that audit scope and ship off by default. The release candidate is unbroadcast. Do not use it to hold real funds. [Release status](README.md#status)

### Added

- **Poseidon2 DEEP-FRI verifier.** `Poseidon2DeepFriBatchVerifier` verifies a Goldilocks `Fp²` DEEP-ALI proof of knowledge of a Poseidon2 preimage. This release adds the Python prover and verifier, Solidity and EntryPoint integration tests, and `starkDeepFri` proof decoding, transcript derivation and verification in `@glaux-eth/sdk` `0.10.0`. The proof can disclose its witness and cannot authenticate SLH-DSA signatures. [Design and measurements](docs/poseidon2-deep-fri.md)
- **Draft EIP-7851 and EIP-8151 migration.** An existing EOA can migrate to a post-quantum-only glaux account at the same address in the local draft simulation. The suite includes `Glaux7851Migration`, the `0xA7` self-delegation shell, `Glaux8151VouchModule` for scoped signature vouches, and `Glaux7851AccountFactsLens`. [Migration guide](docs/eip7851-migration.md)

### Changed

- **Immutable STARK scheme selection.** `StarkBatchAggregator` pins `SCHEME_ID` in its constructor, and `GlauxStarkDailyValidator` reads and pins the same value at deployment. The Poseidon2 integration fixture uses scheme `1` (`0x01`, the SLH-DSA-SHA2-128s identifier). Scheme `3` (`0x03`) selects the companion prover's experimental `P2SPX-C-GL8-128s` signature scheme. The Python batch codec and SDK support both identifiers (`STARK_SCHEME_P2SPX_C_GL8_128S = 3` in the SDK). [Scheme selection](docs/pq-stark-aggregator-spec.md#experimental-daily-scheme)
- **Companion evidence.** The post-quantum guide records the end-to-end Rust prover and EVM verifier measurements from `glaux-eth/pq-stark-prover`. `P2SpxBatchVerifier` uses `14,264 B` of runtime and direct proof verification costs `6.22M` to `6.90M` gas. The guide also records ERC-4337 flow costs and soundness bounds. `glaux-eth/pq-compact-module` is an archived read-only Falcon-512 benchmark reference (later retired to a private archive). [Companion measurements](docs/post-quantum.md#transparent-stark-prover-and-verifier)
- **Public documentation.** The README consolidates release status, distinguishes the audit-ready core from experimental R&D, and explains how native post-quantum calls fit alongside optional ERC-4337. The guides align custody instructions and qualification limits, and the README carries the project attribution.

### Verification

- The `v0.10.0` code at `18077525` recorded 100.00% LCOV branch coverage across all 26 executable `src/` files (913/913 branches). The Prague coverage run passed 4,073 tests. Prague and Osaka bytecode agree for 34/34 lock entries. The strict Osaka `GlauxSize` suite passed 33/33. The targeted mutation catalog contains 65 mutants across 15 module sources. [Release evidence](docs/evidence.md#v0100-module-and-client-evidence)
- SDK typechecking and builds passed, and 1,054 tests passed across 70 suites. [SDK verification](docs/sdk.md#development)

## [0.9.0] - 2026-12-14

**Unaudited, unbroadcast candidate for the local test bench only.** Do not use real funds. The core contracts and [deployment manifest](deploy/glaux-k1-testnet-candidate.json) remain frozen at `v0.6.0` (`d7dfcb46`). All 28 contracts in [`codehash.lock`](codehash.lock) have `canonical: false` and identical Prague and Osaka bytecode. The strict Osaka [`GlauxSize`](test/size/GlauxSize.t.sol) checks passed 31/31, and the [coverage gate](docs/evidence.md#current-ci-scope-and-exclusions) recorded 854/854 LCOV branches (100%) across 22 executable `src/` files (4,022 coverage tests passed). The 2026-12-10 broadcasts on Ethereum, Base and Arbitrum Sepolia deployed `v0.4.0`.

### Opt-in contracts

All [modules](src/modules/) are unaudited and off by default.

- `GlauxPqDailyModule` and `GlauxPqPolicyModule` accept SafeERC20-style empty returns from tokens such as USDT and bind ERC-4337 paymaster sponsorship data to the signature. The policy module reserves a separate fee ring for freezes and cancellations.
- `GlauxClassicalPolicyModule` adds a pre-`MIGRA` anti-theft policy for module operations. It supports rolling 24-hour caps, a 1-hour to 30-day transfer delay, `emergencyFreeze`, guardian cancellation, USDT-style empty returns and paymasters. `EMERGENCY_FEE_RING_TAG` isolates defensive fees. Core spends bypass the policy.
- `GlauxKeystoreAnchor` records PQ-authorized checkpoints on L1. `GlauxL2KeystoreAdapter` mirrors them through account and storage Merkle Patricia proofs against a supplied L1 state root. Consumers must establish finality separately.
- `GlauxStarkDailyValidator` binds an ERC-7579 account’s enrolled keys and threshold to `StarkBatchAggregator`.
- `TransparentFriBatchVerifier` checks Goldilocks FRI proximity and boundary openings with configurable proof-of-work grinding. [`scripts/stark/`](scripts/stark/) provides a Python reference prover and a calibrated gas benchmark. The verifier alone cannot authenticate SLH-DSA signatures.
- `GlauxPqAccountFactsLens`, `GlauxPqAccountFactsShim` and `GlauxPqAccountFactsAdapter` provide stateless introspection based on the proposed `IPostQuantumAccount` interface ([ethereum/ERCs PR #2327](https://github.com/ethereum/ERCs/pull/2327)).

### SDK and assurance

- [`@glaux-eth/sdk` `0.9.0`](docs/sdk.md#opt-in-contracts-and-client-checks) adds `classicalPolicy`, `l1L2Keystore`, `starkDailyValidator`, `pqAccountFacts`, `preflightGuards` and `sponsoredSweep` with no new runtime dependencies. The SDK suite covers 1,043 tests across 70 suites.
- The [live PQ/AA matrix](docs/pq-aa-matrix.md) records successful `V`, `F` and `0x100` calls on all three Sepolia networks. Pimlico Alto and Candide Voltaire returned 18/18 counterfactual birth estimates. Twelve passed the 500,000-gas threshold on Base and Arbitrum. All six Ethereum Sepolia estimates exceeded it. The probes sent no operations.
- [`CorrelatedKeyAndDelayedDelivery.t.sol`](test/assurance/CorrelatedKeyAndDelayedDelivery.t.sol) exercises correlated keys and delayed updates. [`SafeEoaAnnualMatrix.t.sol`](test/comparison/SafeEoaAnnualMatrix.t.sol) and [`annual_cost_matrix.py`](scripts/tools/annual_cost_matrix.py) compare annual costs. [`run_mutation_campaign.py`](scripts/tools/run_mutation_campaign.py) covers 43 mutants across all 11 `src/modules/*.sol` files.
- The [specification](docs/spec/README.md) and 26 top-level guides document personal self-custody, [custody profiles](docs/client-guidance.md#custody-profiles) and [wallet comparisons](docs/comparison.md) updated on 2026-12-14. CI checks public prose for first-person plural pronouns and keeps named comparisons out of the README and overview.

## [0.8.0] - 2026-12-13

**Summary:** Expands opt-in post-quantum modules (`Glaux7579Adapter` `1.1.0` aggregator support, `StarkBatchAggregator`, `GlauxPqDailyModule`, `GlauxPqPolicyModule`), offline STARK and keystore verifiers, and `@glaux-eth/sdk` `0.8.0` while keeping core contracts frozen at `v0.6.0`.

The opt-in modules use external verifier interfaces `IStarkBatchVerifier`, `IDailyPqVerifier` and `IPqPolicyVerifier`. This repository includes no audited production STARK or Falcon verifier.

**Unaudited reference release (core frozen at `v0.6.0` `d7dfcb46`, opt-in `src/modules/` expanded).** The core contracts `GlauxAccount`, `GlauxCold`, `GlauxChecks`, `GlauxEntry`, `GlauxSlhVerifier`, and `P256Verifier`, the optional `FalconSessionValidator`, their [`codehash.lock`](codehash.lock) entries, and the six-node [candidate manifest](deploy/glaux-k1-testnet-candidate.json) remain byte-identical to the `v0.6.0` (`d7dfcb46`) unaudited baseline. The raw candidate manifest omits `chains`. The SDK normalizes it to `chains: {}`. This release expands the opt-in, OFF-by-default `src/modules/` suite. `Glaux7579Adapter` `1.1.0` gains ERC-4337 `IAggregator` support. The release adds `StarkBatchAggregator`, `GlauxPqDailyModule`, and `GlauxPqPolicyModule`. New and changed module entries are locked in `codehash.lock` with `canonical: false`. The release also adds an offline L1→L2 keystore proof verifier, a Python STARK batch codec, and the SDK `starkBatch` and `pqPolicy` builders. Every module is a local test-bench artifact that requires its own audit and qualification. Do not use any candidate build to hold real funds.

### Added

- **Opt-in `src/modules/` post-quantum module suite (OFF by default).**
  - [`src/modules/StarkBatchAggregator.sol`](src/modules/StarkBatchAggregator.sol) is a permissionless ERC-4337 EntryPoint v0.7 `IAggregator` for transparent, hash-based STARK batches. `submitBatch` registers a `BatchHeader` (`HEADER_VERSION = 1`, `MAX_BATCH_SIZE = 1 << 16`, `MAX_BATCH_TTL = 7 days`, `SCHEME_ID = 1` for SLH-DSA-SHA2-128s) only after the pinned `IStarkBatchVerifier.verifyProof(bytes32,bytes)` accepts the proof against `publicInputsHash(BatchHeader)`. Submission is non-blocking across distinct headers. Provers choose `batchSeq >= 1` and `prevHeaderHash` independently. A repeat header hash raises `BatchAlreadySubmitted`. `validateUserOpSignature`, `validateSignatures`, and `aggregateSignatures` verify each operation's Merkle path against the registered root. The aggregator recomputes `userOpHash(PackedUserOperation)` locally and decodes the per-operation signature behind a fixed `SIG_PREFIX_LENGTH` envelope. [STARK aggregator specification](docs/pq-stark-aggregator-spec.md)
  - [`src/modules/GlauxPqDailyModule.sol`](src/modules/GlauxPqDailyModule.sol) is a daily post-quantum spending module. It computes the EIP-712 `DailyAuthorization` digest, enforces a uniform per-token `periodCap`, and keeps persistent ERC-20 `approve` reservations. It enforces the signed fee ceiling, `MAX_FEE_WEI` per operation and `MAX_PERIOD_FEE_WEI` per fixed period. It supports a direct verifier and an optional aggregator that accepts the one-byte signature `0x01`. The STARK envelope uses a different format. [Daily authorization](docs/pq-daily-aggregation.md#2-daily-authorization-commitment)
  - [`src/modules/GlauxPqPolicyModule.sol`](src/modules/GlauxPqPolicyModule.sol) is a post-quantum policy vault module. It keeps rolling 24-hour, 8-entry rings per `(asset, counterparty)` and an asset aggregate under `address(0)`. Capped approvals reserve persistent `RESERVED_TIMESTAMP` headroom, and revocation starts a full-window cooldown. Only allowlisted transfers may enter the delay queue (`MIN_DELAY = 1 hour`). They bypass the asset caps at execution. Approvals stay on the immediate path and even revocations require an allowlisted spender. Its `validationData` binds the delay and the earlier of the signed and queued expiries. Both the operating key and the reserve can freeze spending or cancel a proposal. Only the reserve can call `unfreeze` and `setAuthority`. The deployment fixes `MAX_FEE_WEI` per operation and `MAX_PERIOD_FEE_WEI` for the rolling 24-hour fee ring.
  - Both EIP-712 digests bind `gasHash = keccak256(abi.encode(accountGasLimits, preVerificationGas, gasFees))`. Changing any of these fields requires a new signature.
  - Strict EIP-170 and EIP-3860 size gates cover all five opt-in modules. The [coverage gate](docs/evidence.md#current-ci-scope-and-exclusions) recorded 634/634 LCOV branches across 16 executable source files.
  - Added module test suites [`test/modules/StarkBatchAggregatorProd.t.sol`](test/modules/StarkBatchAggregatorProd.t.sol), [`test/modules/Glaux7579AdapterAggregator.t.sol`](test/modules/Glaux7579AdapterAggregator.t.sol), [`test/modules/GlauxPqDailyModule.t.sol`](test/modules/GlauxPqDailyModule.t.sol), [`test/modules/GlauxPqPolicyModule.t.sol`](test/modules/GlauxPqPolicyModule.t.sol), and the separate policy vault prototype [`test/pq-daily/GlauxPqPolicyVault.t.sol`](test/pq-daily/GlauxPqPolicyVault.t.sol) (`#73`–`#75`). Earlier `v0.8.0` work added the PoC suites [`test/pq-daily/GlauxPqDailyModule.t.sol`](test/pq-daily/GlauxPqDailyModule.t.sol) and [`test/pq-daily/StarkBatchAggregator.t.sol`](test/pq-daily/StarkBatchAggregator.t.sol) (`#68`, `#70`).
- **Offline tooling.**
  - Added [`scripts/tools/pq_stark_batch_codec.py`](scripts/tools/pq_stark_batch_codec.py), a canonical STARK batch codec. It covers the operation, key-set, signature-digest, and batch-header commitments, the domain-separated Keccak-256 Merkle tree, and strict ABI framing of the per-operation and aggregated signatures (`#71`).
  - Added [`scripts/tools/verify_l1_l2_proof.py`](scripts/tools/verify_l1_l2_proof.py), an offline L1→L2 keystore checkpoint verifier. It checks account identity, the enrollment commitment chain, and the anchor head word, and it verifies `eth_getProof` account and storage inclusion with a strict RLP decoder and a Keccak-256 Merkle Patricia trie verifier (`#72`). [L1→L2 keystore proofs](docs/l1-l2-keystore-proofs.md)
- **TypeScript SDK (`@glaux-eth/sdk` `0.8.0`).**
  - `sdk/src/pqDaily.ts` provides `DailyAuthorization` EIP-712 encoding and hashing (`encodeDailyAuthorization`, `hashDailyAuthorization`), call, asset-limit, and signer-set commitments (`hashDailyCalls`, `hashDailyAssetLimits`, `hashDailySignerSet`), the `evaluateFeeCap` fee check, `buildDailyAuthorization`, and the `glaux-sdk daily-auth` CLI (`#67`, `#69`).
  - [Cross-language tests](sdk/test/cross-language.test.ts) compare Python and TypeScript Merkle roots, depths and every sibling path, including partial trees padded at the leaf level. They also compare header and public-input hashes and signatures with and without the 60-byte adapter prefix.
  - Added [`sdk/src/starkBatch.ts`](sdk/src/starkBatch.ts) for STARK batch commitments and framing and [`sdk/src/pqPolicy.ts`](sdk/src/pqPolicy.ts) for `GlauxPqPolicyModule` builders, with shared strict readers in [`sdk/src/strict.ts`](sdk/src/strict.ts). [`sdk/src/index.ts`](sdk/src/index.ts) re-exports both modules. Tests are in [`sdk/test/stark-batch.test.ts`](sdk/test/stark-batch.test.ts) and [`sdk/test/pq-policy.test.ts`](sdk/test/pq-policy.test.ts) (`#76`).

### Changed

- **`Glaux7579Adapter` `1.1.0` (`glaux.Glaux7579Adapter.1.1.0`).** The adapter now accepts an ERC-4337 aggregator result from a validator only for an aggregator that the account has configured with `setAggregator` (`isAggregatorAuthorized`). It preserves the validity window and issues the execution ticket on both the direct and the aggregated branch. Adapter state stays bound to `G.INIT_POLICY_SLOT`, and every delegated frame still passes the 8-slot core frame guard. Its `codehash.lock` entry changes. The core does not change (`#74`). [ERC-7579 adapter and aggregation](docs/pq-daily-aggregation.md#frozen-forwarding-path)
- **Specification parity.** [docs/pq-stark-aggregator-spec.md](docs/pq-stark-aggregator-spec.md) now specifies `IStarkBatchVerifier.verifyProof(bytes32,bytes)` over `publicInputsHash(BatchHeader)`, the `SIG_PREFIX_LENGTH` signature envelope, and the constants of `StarkBatchAggregator`. [docs/pq-daily-aggregation.md](docs/pq-daily-aggregation.md) now specifies the EIP-712 `DailyAuthorization` digest of `GlauxPqDailyModule` and `sdk/src/pqDaily.ts`.
- **Documentation.** Status banners, milestones, evidence, SDK reference, post-quantum design, overview, threat model, and comparison pages describe `v0.8.0`.
- **Frozen core baseline.** `GlauxAccount`, `GlauxCold`, `GlauxChecks`, `GlauxEntry`, `GlauxSlhVerifier`, `P256Verifier`, and `FalconSessionValidator` remain byte-identical to [`v0.6.0`](#060---2026-12-11) (`d7dfcb46`).

## [0.7.0] - 2026-12-13

**Summary:** Keeps `src/` frozen at `v0.6.0` while adding `GlauxVault`, EntryPoint `v0.8`/`v0.9` hash helpers, durable Node file journaling, ERC-7562/ERC-7579 test suites, and recovery and PQ-AA verification tooling.

**Unaudited reference release (`src/` frozen at `v0.6.0` `d7dfcb46`).** Core contract sources (`src/`) and [`codehash.lock`](codehash.lock) remain byte-identical to the `v0.6.0` (`d7dfcb46`) unaudited baseline for audit. This release adds vault, fanout, and sweep safeguards to the TypeScript SDK, plus EntryPoint `v0.8`/`v0.9` EIP-712 hash helpers and a durable Node file journal. It also adds local ERC-7579 interoperability tests, ERC-7562 validation and non-zero fee profiles, standalone recovery proof verification, and PQ-AA bundler matrix tooling. A companion experimental module repository was published. Do not use any candidate build to hold real funds. Companion repository: `pq-compact-module` (later retired to a private archive).

### Added

- **TypeScript SDK (`@glaux-eth/sdk` `0.7.0`).**
  - Added the `GlauxVault` facade for personal post-quantum vault workflows, including `n = 0` PQ-only birth planning and EOA sweep orchestration (`#55`).
  - Added `userOpHashV08`, `userOpHashForVersion`, `packedUserOpStructHash`, and `entryPointDomainSeparator`. The test suite checks the helpers against independent in-test EIP-712 reference encoders matching the EntryPoint `v0.8` and `v0.9` specifications. [`sdk/test/erc4337-v08.test.ts`](sdk/test/erc4337-v08.test.ts)
  - Distinguished plain EOA vs EIP-7702 delegated EOA (`0xef0100...`) sweep sources in `planEoaSweep` (`source: "eoa" | "eip7702" | "unchecked"` and `DELEGATED_SOURCE` warning) while keeping destination/module delegation guards strict (`#50`).
  - Added `commitmentHigh` verification in `planMultichainFanout` and the `@glaux-eth/sdk/node` `FileJournalStore` helper (`#49`).
  - Added realistic non-zero ERC-4337 fee profiles to the multichain PQ demo (`sdk/examples/multichain-pq-7579-demo.ts`, `#52`).
- **ERC-4337 bundler compliance & third-party ERC-7579 interoperability.**
  - Enforced ERC-7562 `LIM-060` (`verificationGasLimit < 500,000`) for the `secp256k1` quorum, fee operations, and native `0x100` P-256 in `test/erc4337/BundlerValidationMatrix.t.sol`. The profiled quorum and P-256 operations also check `LIM-030` headroom. [Bundler validation matrix](docs/bundler-and-erc6492.md#erc-7562-limits-and-post-quantum-creation)
  - Added an ERC-7579 interoperability suite that tests locally implemented third-party validator, executor, and hook patterns against `Glaux7579Adapter`. [ERC-7579 interop](docs/erc7579-interop.md#offline-harness-and-upstream-deployments)
- **Standalone verification & PQ-AA matrix tooling.**
  - Added [`scripts/tools/verify_recovery_proof.py`](scripts/tools/verify_recovery_proof.py) and [docs/recovery-proof-runbook.md](docs/recovery-proof-runbook.md) for reproducible offline/RPC multichain recovery proof verification (`#54`).
  - Extended [`scripts/bundler/probe_bundler.py`](scripts/bundler/probe_bundler.py) and added [`scripts/bundler/pq_aa_matrix.py`](scripts/bundler/pq_aa_matrix.py) and [docs/pq-aa-matrix.md](docs/pq-aa-matrix.md) for reproducible PQ-AA bundler and L1 data-cost comparisons (`#53`).
- **Companion repository, research specs & visual assets.**
  - Published `glaux-eth/pq-compact-module` (later retired to a private archive) as a separate experimental, unaudited, off-by-default repository for `CompactModuleV2`, `CompactKeyRegistry`, and Falcon-512 EVM verifiers.
  - Added the `v0.8+` L1→L2 state-proof keystore research specification in [docs/l1-l2-keystore-proofs.md](docs/l1-l2-keystore-proofs.md) (`#60`).
  - Added pixel-art cover and mark variants under [`docs/assets/`](docs/assets/) (`#57`).

### Changed

- **SDK hardening.** `planMultichainFanout` and `GlauxVault.planFanout` support bootstrapping through `GlauxEntry` on untouched chains and check for module-state divergence. Implementation-family checks reject the historical `0.4.0` and `0.5.0` manifests for native `n = 0` PQ birth. `confirmSweep` revalidates the live destination, module, and token contracts before signing. An optional `extraReserveWei` lets callers include rollup L1 data fees in the native sweep reserve. [TypeScript SDK](docs/sdk.md)
- **Personal self-custody documentation & README.** Refocused [`README.md`](README.md) and synced documentation around personal self-custody, `n = 0` PQ birth / immediate `MIGRA` urgency, `Glaux7579Adapter` (`_moduleFrameFault`), and ZeroDev `leanSPHINCS` comparisons (`#48`), and removed the hero cover banner from [`README.md`](README.md) while keeping the repository focused on protocol specifications and evidence.
- **Frozen `src/` audit baseline.** Core contracts in `src/` and [`codehash.lock`](codehash.lock) remain unchanged from [`v0.6.0`](#060---2026-12-11) (`d7dfcb46`).

## [0.6.0] - 2026-12-11

**Summary:** Establishes the frozen pre-canonical core baseline (`d7dfcb46`) with native `n = 0` PQ-only birth, opt-in ERC-7579 modularity (`Glaux7579Adapter`, 8-slot core frame guard, `O(1)` kill-switch), sender-aware ERC-1271 relay, and offline address verification.

**Unaudited reference release.** The deterministic testnet candidate is for the local test bench only. The lock and manifest are marked `canonical: false`, and the raw candidate manifest omits `chains` (which `@glaux-eth/sdk` normalizes to an empty chain map `chains: {}`). The `v0.6.0` candidate is unbroadcast. The 2026-12-10 broadcasts on Arbitrum Sepolia, Base Sepolia, and Ethereum Sepolia deployed `v0.4.0`. Do not use the candidate to hold real funds.

### Added

- **Opt-in ERC-7579 modularity (OFF by default) with 8-slot core frame guard and `O(1)` kill-switch.**
  - Classical accounts can now opt into an external code-hash-pinned module before `MIGRA` via `OP_SET_MODULE = 5` (authorized by two distinct classical keys). The post-quantum quorum can authorize a module through `MIGRA`, `SEL_PQ_MODULE`, or the native `n = 0` birth commitment. With ERC-7579 OFF (default), accounts execute zero third-party `DELEGATECALL`s and contain zero roles, delays, or single-key authority.
  - Added the optional external singleton `Glaux7579Adapter` for ERC-7579 validators, executors, and hooks for spending limits, timelocks, or role-based execution. Compatibility with specific third-party ERC-7579 modules is not yet verified.
  - Every delegated module frame is checked on return by the **8-slot core frame guard** (`_moduleFrameFault`). Any change to the eight core-guarded storage slots (state word, post-quantum root, module and scheme records, published-configuration key, and initialization policy) outside the transitions allowed by [Specification §5.10](docs/spec/spec-part-02.md#510-dispatch-and-standard-interfaces) reverts the whole call.
  - The holder retains an **`O(1)` kill-switch**. A quorum-signed epoch rotation or module revocation cuts off module authority on each network where it is delivered. Lagging networks keep the old module until delivery. A fresh `initPolicyHash` for the new activation orphans adapter state pre-written for a future epoch. On a copy whose core has been replaced (`UPGRADED`), the replacement core preserves `INIT_POLICY_SLOT`, so only the epoch rotation applies there.
- **Native `100% PQ-only` birth (`n = 0`) and `CompactModule v2`.**
  - Accounts can now initialize directly in `MODE_PQ` from block 0 with `n = 0` classical slots and `2 <= m <= 4` `SLH-DSA-SHA2-128s` reserve fingerprints, eliminating all classical elliptic-curve paths (`ecrecover` and `P-256`) from creation with the option to commit an initial daily post-quantum module triple in the `CREATE2` address.
  - Added support for `CompactModule v2`, an external Falcon-512 daily post-quantum singleton supporting ERC-4337 v0.7 `validateUserOp` and optional paymasters, usable from block 0 on `n = 0` accounts or installed through `MIGRA` or `SEL_PQ_MODULE` alongside built-in two-key `SLH-DSA` fallback spending (`pqSpend`).
- **Zero-dependency offline counterfactual address and birth-proof verifier (`scripts/tools/verify_address.py`).**
  - Verifies the deterministic `CREATE2` clone address and every classical and `SLH-DSA` birth proof offline (`python3 -I -S scripts/tools/verify_address.py --proofs all`) with zero third-party packages or network calls.

### Changed

- **Public documentation overhaul.** Updated [`README.md`](README.md), [docs/overview.md](docs/overview.md), [docs/comparison.md](docs/comparison.md), and [docs/client-guidance.md](docs/client-guidance.md) for `v0.6.0`, covering opt-in ERC-7579 (`Glaux7579Adapter`, 8-slot `_moduleFrameFault` guard, `O(1)` `INIT_POLICY_SLOT`-bound kill-switch), coexistence of hybrid birth + `MIGRA` and native `n = 0` `100% PQ-only` birth with optional `CompactModule v2`, single-device everyday UX without a mandatory second daily hardware device (`A+B` everyday vs disjoint `C+D` exit), principled rejection of EIP-7702 as a root authority, offline counterfactual verification (`verify_address.py --proofs all`), and updated comparisons against Safe, ZeroDev Kernel, Coinbase Smart Wallet, Biconomy Nexus, and EIP-7702.
- **Frozen bytecode, candidate deployment, and verification.** [`codehash.lock`](codehash.lock) locks the compiled `src/` artifacts (`14` contracts, identical under Prague and Osaka). The [computed deployment manifest](deploy/glaux-k1-testnet-candidate.json) records the six-node NICK CREATE2 DAG with salts `keccak256("glaux/deploy/v1/" || role)` (`Glaux7579Adapter` 20,567 B runtime / 20,785 B initcode and `FalconSessionValidator` 10,699 B runtime / 11,006 B initcode are optional modules outside the six-node core DAG). Initcode sizes below exclude constructor arguments.

| Role | Contract | Runtime | Initcode | Candidate address |
|---|---|---:|---:|---|
| `F` | `P256Verifier` | 3,470 B | 3,497 B | `0xA8Aa7d6525aB427D1A4a51cE2a4b2ad7D97d6EF3` |
| `V` | `GlauxSlhVerifier` | 2,058 B | 2,086 B | `0x8E54Ce06A80620061bf0c54251F5F888b800CAf9` |
| `C` | `GlauxChecks` | 21,687 B | 21,994 B | `0xD09dfd9DAEF8A1c6b89b54c759351913917D3a2d` |
| `R` | `GlauxCold` | 20,794 B | 21,128 B | `0x3b7A0Ba150d21F5081Ad382E325D26a9536882da` |
| `I` | `GlauxAccount` | 22,956 B | 23,552 B | `0x91cc8B13A3860F6b35DDb2E6860825E833b0dC06` |
| `Entry` | `GlauxEntry` | 6,250 B | 6,595 B | `0x1338667649bBfb818ee6d9F938CF34C3f722b79f` |

The candidate constructors bind the following runtime hashes: `CHECKS_HASH = 0xb08ebf8c79fb1ce79dd4013face5b96bc148674ab6a6b3a09df7d916bb5ec351`, `COLD_HASH = 0x52d43c7c23cb019b86bef9188ba50fcb8cdc098f630e9a5214e6647b273a4cba`, `P256_SOFT_HASH = 0x861fcab33b8882c3e9d109fdeaf29d2c8b62a06079561b1c0b106c1ce04575f4`, `SLH_VERIFIER_HASH = 0xe12f569992d5fe0c2c122e12f661ee1af45c14df882f3c4f37258f42b4207039`. `GlauxEntry` verifies the clone creation hash `GlauxAccount.initHash() = 0xbd6395082d01ccc117201e039861fec195ca8abc740682d61df84285839a6ce6`. See [candidate evidence](docs/evidence.md#v060-pre-canonical-candidate).
- **Module wire and relay changes.** Module configuration commits `initPolicyHash`. Native PQ birth, `MIGRA`, and `pqSetModule` encode the module triple. The static ERC-1271 relay preserves the original sender for sender-aware validators. The cold runtime handles `publishConfig`.
- **Verification.** The release coverage run passed 3,582 of 3,582 tests and recorded 485/485 (100%) LCOV branches across 13 executable `src/` files (including `Glaux7579Adapter` and `FalconSessionValidator`). The committed parity manifest lists 76 vector files, with 15,057 vectors in 64 parity files exercised under Prague and Osaka, plus 12 machine files. The SDK release check recorded 532/532 tests across 53 suites, plus an offline packed tarball consumer check and a live two-chain Osaka Anvil demonstration.

## [0.5.0] - 2026-12-11

**Summary:** Adds the PQ-only user-controlled core upgrade channel (`SEL_UPGRADE`), encrypted reserve seed custody, independent clear signing, and cross-language recovery descriptor interoperability.

**Unaudited reference release.** The deterministic testnet candidate is for the local test bench only. The lock and manifest are marked `canonical: false`, and the SDK loads the manifest with `chains: {}`. The v0.5.0 candidate is unbroadcast. The 2026-12-10 broadcasts on Arbitrum Sepolia, Base Sepolia, and Ethereum Sepolia deployed `v0.4.0`. Do not use the candidate to hold real funds.

### Added

- **Wallet display and independent clear signing (#35).** `inspectAccountCalldata` decodes calls and presents signing risks. `verifyClearSigningIntent` decodes the operation and checks its digest against an independently supplied expectation before per-seat `Glaux*Vote` wrapping, displaying chain-agnostic scope for chain-independent operations (`SEL_CONFIG`, `SEL_PQ_CERT`, `SEL_MIGRA`, `SEL_PQ_MODULE`, `SEL_UPGRADE`) and, for ERC-4337 user operations, displaying nonce, `initCode` presence, payer (`Self-funded` or paymaster address), and maximum authorized fee computed from the signed gas and paymaster fields. The SDK also adds encrypted recovery backups, passkey relying-party audits, and multichain catch-up planning.
- **Cross-language recovery descriptor interoperability.** `@glaux-eth/sdk` and the Python CLI in [`scripts/recovery/`](scripts/recovery/) round-trip `glaux.recovery-descriptor.v1` descriptors across historical `v0.4.0` and `v0.5.0` accounts—including base, migrated (`migra`), upgraded (`upgrade`), and multi-snapshot same-chain histories—enforced by cross-language CI round-trip tests.
- **Encrypted post-quantum seed custody (#36).** `pqCustody.ts` adds encrypted reserve seed envelopes. Integrity checks sign fresh challenges in the `glaux.healthcheck.v1` FIPS 205 context, separate from the empty context used for operational signatures. The SDK also checks declared reserve key-source diversity.
- **User-controlled core upgrades.** [Specification §8](docs/spec/spec-part-03.md#8-code-upgrades) defines `SEL_UPGRADE = 0x0a802238`. Tag `0x00` activates a core replacement at the same account address and emits `Upgraded(uint32,address,bytes32)`. Two distinct current SLH-DSA reserve keys sign the account, target, runtime code hash, increasing epoch, `validUntil`, and full PQ root. Activation checks the target layout, sets `UPGRADED`, and preserves `MODE_PQ`. Tag `0x01` transports calldata to the optional PQ scheme pinned in `PQ_SCHEME_SLOT` and `PQ_SCHEME_HASH_SLOT`. Execution of that transport requires `MODE_PQ | UPGRADED`. The return guards prevent a delegated frame from clearing those set flags or changing the active core record. A scheme frame also preserves its own routing record and the PQ root. `isPqMode()` and `pqRoot()` form ERC-165 interface `0xc73bddda`. Forwarded ERC-1271 verification runs in a static frame through `GlauxChecks.relaySignature`.

### Changed

- **Repository and package metadata (#34).** Updated public repository links and added npm metadata.
- **Brand assets (#37).** Refreshed the owl and wordmark and enlarged the README hero.
- **SDK alignment with protocol v0.5.0.** The `@glaux-eth/sdk` package metadata remained `0.1.0-alpha.0`. That release embedded the new candidate pins and added upgrade codecs and digests, mandatory `currentEpoch` and `currentPqRoot` for activation digest verification, and mandatory `currentEpoch` for `UpgradeJournalRecord`. Activation verification enforces `u < n <= u + 2^16` (where `u` is the current core epoch); the signing journal enforces `n = max(u, highestSigned) + 1` for new releases while permitting `validUntil` expiry renewal for the current undelivered release with identical target, code hash, and PQ root. Recovery adds `decodeUpgradedLog` and reads the preserved scheme slots `Q,H`. EIP-5792 gates upgraded or migrated accounts on pinned live code and the relevant qualified core and scheme hashes. The SDK CI job checks the packed npm artifact.
- **Solidity and oracle parity.** Aligned the upgrade dispatch, replay and coverage suites, the Python oracle and its vectors, and the comparative harness with the new core and deployment pins.
- **Verification.** The release coverage run passed 3,498 of 3,498 tests and recorded 356/356 (100%) LCOV branches across 11 executable `src/` files. The committed parity manifest lists 76 vector files, with 15,005 vectors in 64 parity files exercised under Prague and Osaka, plus 12 machine files. The SDK release check recorded 501/501 tests across 53 suites. The docs gate rejects obsolete upgrade-channel claims outside this changelog.
- **Frozen bytecode and candidate deployment.** [`codehash.lock`](codehash.lock) pins the compiler output. The [computed deployment manifest](deploy/glaux-k1-testnet-candidate.json) records the NICK CREATE2 DAG with salts `keccak256("glaux/deploy/v1/" || role)`. Initcode sizes below exclude constructor arguments.

| Role | Contract | Runtime | Initcode | Candidate address |
|---|---|---:|---:|---|
| `F` | `P256Verifier` | 3,470 B | 3,497 B | `0xA8Aa7d6525aB427D1A4a51cE2a4b2ad7D97d6EF3` |
| `V` | `GlauxSlhVerifier` | 2,058 B | 2,086 B | `0x8E54Ce06A80620061bf0c54251F5F888b800CAf9` |
| `C` | `GlauxChecks` | 20,378 B | 20,685 B | `0x7eeb55A568A267465A1744B24c2B7C78c388bE7C` |
| `R` | `GlauxCold` | 17,796 B | 18,130 B | `0xF787C1aA21a75352B7F72Dba97bDbD3811db4a80` |
| `I` | `GlauxAccount` | 22,464 B | 23,060 B | `0x00f477C6169B84121A27A1E79c17Ba127f370576` |
| `Entry` | `GlauxEntry` | 5,428 B | 5,773 B | `0xf383e8D0C2ECEF63454F75f27b69086c3fC8DE0B` |

The candidate constructors bind the following runtime hashes.

- `CHECKS_HASH = 0x67fcb4dcdadac063835a74bc844ccae382dcc45c937a212eb34b4e02d6f2cce2`
- `COLD_HASH = 0x091784fbcb8b821c9caef395cc47eee0a963516eee4cba6379a9ed6b4aaa1f00`
- `P256_SOFT_HASH = 0x861fcab33b8882c3e9d109fdeaf29d2c8b62a06079561b1c0b106c1ce04575f4`
- `SLH_VERIFIER_HASH = 0xe12f569992d5fe0c2c122e12f661ee1af45c14df882f3c4f37258f42b4207039`

`GlauxEntry` verifies the clone creation hash `GlauxAccount.initHash() = 0xe7aa4c93f7865c4eabfa5d1c7c58b2daea3024f58bb060142f3e83c6b274bd7a`.

## [0.4.0] - 2026-12-10

**Summary:** Introduces the TypeScript SDK (`@glaux-eth/sdk`), hardens core call-overhead and module guards with `SLH_VERIFIER_HASH` pinning, and adds write-before-sign recovery journaling and testnet qualification gates.

Core contract hardening, TypeScript client SDK, and recovery tooling pre-release with a new `src/` bytecode tree and `codehash.lock` (`canonical: false`). **Unaudited. At the tag, `codehash.lock` recorded literals for the local test bench only and the candidate manifest had no recorded deployments. Do not use with real funds.**

### Added

- **`SLH_VERIFIER_HASH` constructor pin and initial `v0.4.0` testnet-candidate manifest.** The `GlauxChecks` constructor requires `EXTCODEHASH(V) == SLH_VERIFIER_HASH` ([Specification §5.1](docs/spec/spec-part-02.md#51-components-and-addresses)). The constructor pins `P256_SOFT_HASH`, `SLH_VERIFIER_HASH`, `CHECKS_HASH`, and `COLD_HASH` bind the deterministic NICK CREATE2 candidate DAG in `deploy/glaux-k1-testnet-candidate.json` (`canonical: false`, `salt = keccak256("glaux/deploy/v1/" || role)`), with `I = 0x196FEA1AB1653a28e51f38Ce4cC0d2EAbC3b9689`, `Entry = 0x54FF4E4c6AB4556A9dC7525948299c2E2BaD40f6`, and `GlauxAccount.initHash() = 0xe69d9c52a1a0b2399091e19a04441cd563c78e1dba278dd28cebdb5b5e428952`; the tagged manifest had no `chains` entries. The `2026-12-08` broadcast on Arbitrum Sepolia (`421614`), Base Sepolia (`84532`), and Ethereum Sepolia (`11155111`) recorded an earlier pre-`v0.4.0` testnet-qualification candidate DAG: the same `F`, `V`, `C`, and `R` nodes as the `v0.4.0` candidate, with an earlier `I` / `Entry` (`0x1A999bA7D65EB904F8ff6769dBaB16c02Bcb27b7` / `0x8075ec877039BA54ae3931C98c6f2014E0E18edE`, [evidence](docs/evidence.md#public-testnet-candidate-deployment-canonical-false)). It is not the `v0.3.0` tag build (its `GlauxChecks` initcode is `18,428 B`, the tag's `18,403 B`), and the `v0.4.0` `I` / `Entry` above had yet to be broadcast at the tag; neither candidate qualifies any network.
- **TypeScript client SDK (`@glaux-eth/sdk` `0.1.0-alpha.0`).** Added the standalone TypeScript package documented in [`sdk/README.md`](sdk/README.md) and [docs/sdk.md](docs/sdk.md), covering `TESTNET_CANDIDATE_K1_MANIFEST`, counterfactual commitments and digests, closed binary codecs, classical and FIPS 205 SLH-DSA signers, `CALL_OVERHEAD_NEW_ACCOUNT`, ERC-4337/ERC-1271/ERC-6492 helpers, anti-equivocation journaling, an EIP-5792 adapter, EOA sweep planning, recovery descriptors, chain reconstruction, and authenticated discovery, guarded by the `sdk` job in [`.github/workflows/ci.yml`](.github/workflows/ci.yml).
- **Manifest-to-build and on-chain verification.** [`.github/tools/check_checks_hash.py`](.github/tools/check_checks_hash.py) verifies the saved manifest against a fresh Forge build, [`test/deploy/NickDag.t.sol`](test/deploy/NickDag.t.sol) asserts the `GlauxAccount` and `GlauxEntry` runtime code hashes, [`test/entry/GlauxEntryConstructor.t.sol`](test/entry/GlauxEntryConstructor.t.sol) tests the `GlauxEntry` `initHash()` constructor check, and [`scripts/testnet/qualify_network.py`](scripts/testnet/qualify_network.py) `--manifest` verifies all six deployed nodes and `GlauxAccount.initHash()` against the manifest. `CALL_OVERHEAD_NEW_ACCOUNT` and `CALL_OVERHEAD` are checked by the `call_overhead` gate below on every qualification pass, with or without `--manifest`.
- **Write-before-sign journal for `sign-update`.** [`scripts/recovery/journal.py`](scripts/recovery/journal.py) and the `sign-update --journal` option of [`scripts/recovery/cli.py`](scripts/recovery/cli.py) record each update intent before any signer runs. An intent is keyed by account and `updateNonce` because the configuration digest carries no chain id. By default the journal is `<descriptor stem>.sign-journal.json`, beside the descriptor. The record is written atomically (temporary file in the same directory, `fsync`, `os.replace`) under an advisory lock. An identical intent re-signs idempotently, and a different intent at the same account and `updateNonce` is refused before signing, leaving the journal unchanged.
- **`call_overhead` qualification gate.** [`scripts/testnet/qualify_network.py`](scripts/testnet/qualify_network.py) (report schema `testnet-qualification/2`) holds the projected overhead of a value call to an empty account against `CALL_OVERHEAD_NEW_ACCOUNT` (`250,000`) and a call to an existing account against `CALL_OVERHEAD` (`39,456`). A network fails qualification when either projection exceeds its bound or the probe is unavailable.
- **Osaka return-guard trace step in CI.** [`.github/workflows/ci.yml`](.github/workflows/ci.yml) runs the two `UpgradedDispatchMatrixTest.test_returnGuard_*` trace tests at `-vvv` under the Osaka profile as well as Prague, matching [`BUILDING.md`](BUILDING.md#run-the-tests).
- **`UNRELEASED_CURRENT_VERSION` and stale-status docs gates.** [`.github/tools/check_docs_consistency.py`](.github/tools/check_docs_consistency.py) rejects stale `What vX.Y.Z contains`, `What is not in vX.Y.Z`, `Status at vX.Y.Z`, and `inactive`/`off`/`not implemented`/`reserved-zero in vX.Y.Z` statements for any version other than the latest release, any non-changelog page that calls the latest release unreleased, and, once `sdk/package.json` exists, retired claims that no public client kit ships.

### Changed

- On 2026-12-10, `deploy/glaux-k1-testnet-candidate.json` and `TESTNET_CANDIDATE_K1_MANIFEST` in `@glaux-eth/sdk` recorded the live `v0.4.0` candidate on Arbitrum Sepolia, Base Sepolia, and Ethereum Sepolia. The candidate remains `canonical: false` and for testing only. The MIT-licensed SDK is available on npm as `@glaux-eth/sdk@0.1.0-alpha.0` under the `alpha` tag.
- **`v0.4.0` core contract hardening and bytecode sizes.** [`src/GlauxAccount.sol`](src/GlauxAccount.sol) and [`src/GlauxEntry.sol`](src/GlauxEntry.sol) enforce `CALL_OVERHEAD_NEW_ACCOUNT` (`250,000` gas for value transfers to empty accounts), harden `MODE_PQ` execution and module-frame state-word guards, apply the same module-forwarding guards to unknown selectors at every call value, and verify `GlauxAccount.initHash()` in the `GlauxEntry` constructor. `GlauxAccount` is now `20,876 B` runtime (`+510 B` vs `v0.3.0`; unlinked initcode `21,458 B`) and `GlauxEntry` is `5,428 B` runtime (unlinked initcode `5,773 B`, `+63 B` vs `v0.3.0`), `GlauxChecks` retains its `18,121 B` runtime (`18,428 B` initcode, `+25 B` vs `v0.3.0` for the `SLH_VERIFIER_HASH` constructor pin), while `GlauxCold` (`15,276 B` / `15,596 B`), `GlauxSlhVerifier` (`2,058 B` / `2,086 B`), and `P256Verifier` (`3,470 B` / `3,497 B`) retain their sizes.
- **Recovery, oracle, `E8`/`E9`, and tooling alignment.** [`scripts/recovery/`](scripts/recovery/) authenticates `pqCert`/`MIGRA` certificates, handles indirect and Multicall3-wrapped deliveries, and hardens reorg-safe anchoring; [`scripts/oracle/`](scripts/oracle/) models `CALL_OVERHEAD_NEW_ACCOUNT` and missing verifiers, removes dead `SEL_UPGRADE`, splits `SPEC`/`V04` profiles, and regenerates machine and parity vectors; [`scripts/e8/`](scripts/e8/) and [docs/e8-comparative-fixtures.md](docs/e8-comparative-fixtures.md) align with the `v0.4.0` NICK CREATE2 DAG (`glaux.e8-manifest.v2`, `glaux.e8-report.v2`); [docs/replay-cost-curve.md](docs/replay-cost-curve.md) updates the `E9` replay curves on `v0.4.0`; [`scripts/bundler/probe_bundler.py`](scripts/bundler/probe_bundler.py) hardens error classification and RPC URL redaction.
- **Coverage, expected-reds, local `PqbProps`, and status banners.** `100%` `src/` Solidity branch coverage now covers `307/307` branches across `11` files (`3,472/3,472` coverage tests); [`test/tools/glaux_expected_reds.txt`](test/tools/glaux_expected_reds.txt) tracks `65` closed keys; `SignedCallGas` is calibrated for Osaka isolation; all `136/136` `PqbProps` tests (`3,262` VS-9 mutation cases) pass locally once the untracked PQB corpus is generated (CI still excludes `PqbPropsTest` because the corpus is untracked); documentation status banners and supported-version notices at the tag described the `v0.4.0` `canonical: false` candidate in `deploy/glaux-k1-testnet-candidate.json`, and [docs/evidence.md](docs/evidence.md#public-testnet-candidate-deployment-canonical-false) labels the `2026-12-08` Sepolia broadcast as an earlier pre-`v0.4.0` candidate DAG, distinct from both the `v0.3.0` tag build and the `v0.4.0` candidate.
- **Fail-closed checks.** [`scripts/recovery/chain.py`](scripts/recovery/chain.py) re-reads the pinned block after reconstructing a chain view and raises `ReorgError` when its hash changed during the read; `--accept-reorg` does not lift this check. [`.github/tools/check_checks_hash.py`](.github/tools/check_checks_hash.py) `--manifest` rejects a manifest without a boolean `canonical` field or without root `steps`, instead of skipping the DAG checks.
- **Build and test documentation.** [`BUILDING.md`](BUILDING.md) documents the live Anvil recovery run in the Solidity CI job, limits `test/tools/glaux_gas_margin.py` to unfiltered default-profile bench logs, and documents the local-only `pqb-modlock`, `pqb-migra`, and `pqb-pqspend` sweeps and their per-directory expected reds ([PQB test instructions](test/pq/README.md#local-pqb-directory-sweeps)). [docs/bundler-and-erc6492.md](docs/bundler-and-erc6492.md#call-gas-of-signed-operations-existing-vs-empty-recipients) and [docs/replay-cost-curve.md](docs/replay-cost-curve.md#warm-and-cold-state-and-the-eip-7623-floor) separate existing and empty recipients, warm and cold state, and the EIP-7623 floor on Osaka.

## [0.3.0] - 2026-12-08

**Summary:** Eliminates quadratic update-replay memory (`O(1)`), adds the `100%` `src/` branch-coverage gate, ERC-4337 recovery unwrapping, local ERC-6492 E2E tests, and deterministic deployment and qualification tooling.

Pre-canonical hardening, dead-branch elimination, constant-memory update replay, recovery/ERC-4337 fixes, and qualification tooling pre-release with a new `src/` bytecode tree and `codehash.lock` (`canonical: false`). Constructor code-hash literals change to `COLD_HASH = 0xeabe28433b7f6a04faee88e08c0e90d04fcdeaf4103f3739f5f20d699b52510a` and `CHECKS_HASH = 0x60ef903a26a28727c15789c267ffe6e1895f26f80d47aca201b25750d476dec6`, while `P256_SOFT_HASH` stays `0x861fcab33b8882c3e9d109fdeaf29d2c8b62a06079561b1c0b106c1ce04575f4`. **Unaudited; runs in the local test bench only (`COLD_HASH`/`CHECKS_HASH` bind test-world addresses); do not use with real funds.**

### Added

- **Gas-linearity CI gate (`MemoryLinearityGate.t.sol`).** [`test/gas/MemoryLinearityGate.t.sol`](test/gas/MemoryLinearityGate.t.sol) enforces `<= 3%` marginal execution-gas drift across `k = 5..100` sequential `updateAndSpend` rotations on Prague and Osaka so quadratic memory expansion cannot silently return.
- **100% Solidity branch coverage CI gate across `src/`.** [`.github/tools/run_branch_coverage.py`](.github/tools/run_branch_coverage.py) and [`.github/tools/check_branch_coverage.py`](.github/tools/check_branch_coverage.py), wired into [`.github/workflows/ci.yml`](.github/workflows/ci.yml) alongside [`test/unit/SrcBranchCoverage.t.sol`](test/unit/SrcBranchCoverage.t.sol), enforce `100%` LCOV Solidity branch coverage (`304/304` branches outside inline `assembly` blocks, zero file exclusions) across all `11` executable Solidity files under `src/` on the Prague profile.
- **ERC-4337 runtime bundler probe and local ERC-6492 E2E suite.** [`scripts/bundler/probe_bundler.py`](scripts/bundler/probe_bundler.py) probes EntryPoint v0.7 bundler reachability and error classification with built-in unsigned profiles and accepts custom signed `PackedUserOperation` payloads (`--ops-json`) for runtime `0x100` P-256 validation checks; [`test/entry/GlauxErc6492E2E.t.sol`](test/entry/GlauxErc6492E2E.t.sol) tests counterfactual, key-rotation, and post-MIGRA ERC-6492 flows locally against `GlauxEntry`; [`test/erc4337/BundlerValidationMatrix.t.sol`](test/erc4337/BundlerValidationMatrix.t.sol) and [docs/bundler-and-erc6492.md](docs/bundler-and-erc6492.md) record the local validation matrix.
- **Deterministic deployment manifest generator, RPC qualifier, and clean-room comparator.** [`scripts/testnet/manifest.py`](scripts/testnet/manifest.py) derives deterministic NICK proxy component addresses offline (reporting `deployable: False` whenever any constructor hash pin is not embedded in creation bytecode), [`scripts/testnet/qualify_network.py`](scripts/testnet/qualify_network.py) qualifies RPC endpoints against protocol and P-256 requirements, and [`test/comparison/Safe2of3Comparator.t.sol`](test/comparison/Safe2of3Comparator.t.sol) provides an MIT clean-room 2-of-3 multisig gas and state comparator.
- **Pre-audit security assurance suite.** [`test/assurance/PreAuditSecurityAssurance.t.sol`](test/assurance/PreAuditSecurityAssurance.t.sol) pins regressions for equal revealed P-256 material (`0` verifier calls), out-of-range scalars, high-`s` secp256k1 rejection, zero-digest forgeries, out-of-order `updateNonce` replay, and truncated `spend` calldata.
- **Repo-wide documentation and CI-sync gates.** [`.github/tools/check_docs_consistency.py`](.github/tools/check_docs_consistency.py) now auto-discovers every top-level `docs/*.md` status banner, verifies every backticked repository file path exists on disk, and enforces exact equality between `BUILDING.md` and [`.github/workflows/ci.yml`](.github/workflows/ci.yml) `--no-match-*` filters.

### Changed

- **Constant `O(1)` memory in `GlauxCold._updateBlocks` and `GlauxChecksBridge`.** Releasing per-block scratch memory after each iteration eliminates quadratic memory expansion across long `updateAndSpend` histories, cutting `k = 255` (the grammar maximum, which exceeds the EIP-7825 `2^24` single-transaction cap and requires multi-transaction chunking on Osaka) execution gas by `56.1%`–`58.6%` (`22.21M` / `20.15M` / `17.54M` on Osaka) and bringing single-transaction `k = 100` WebAuthn replay down to `9.80M` gas (well within `2^24`); [docs/replay-cost-curve.md](docs/replay-cost-curve.md) is updated with the new Prague and Osaka measurements.
- **Runtime sizes.** `GlauxAccount` 20,366 B (`-674 B` vs `v0.2.0`; initcode 20,948 B), `GlauxChecks` 18,121 B (initcode 18,403 B), `GlauxCold` 15,276 B (`-403 B`; initcode 15,596 B), `GlauxEntry` 5,428 B (initcode 5,710 B), `GlauxSlhVerifier` 2,058 B (initcode 2,086 B), `P256Verifier` 3,470 B (initcode 3,497 B).
- **Documentation clarity.** Clarified the mobile-first contract-vs-client boundary, hardware-backed OS keystore / offline dormant SLH-DSA reserve custody before consumer FIPS 205 hardware, correlated-key quorum boundaries, and measured architectural strengths across [`README.md`](README.md), [docs/overview.md](docs/overview.md), [docs/comparison.md](docs/comparison.md), [docs/post-quantum.md](docs/post-quantum.md), [docs/threat-model.md](docs/threat-model.md), and [docs/client-guidance.md](docs/client-guidance.md). Status banners and supported-version notices now reference `v0.3.0`.

### Removed

- **Unreachable `ROTATED == 0`, `UPGRADED` forwarding, and `p > limit` dead branches.** `GlauxCommit.checkCommitment` and `checkCommitmentFor` now require `ROTATED` unconditionally without the unreachable pre-birth `CREATE2` branch; `GlauxAccount` removes the four unreachable `UPGRADED` forwarding branches (`UPGRADED` stays reserved-zero and fails closed across all ports until [Specification §8](docs/spec/spec-part-03.md#8-code-upgrades) ships); `GlauxCold._checkChange` removes the unreachable `p > limit` guard. The independent Python oracle and all `75` committed parity vector files are regenerated to match.

### Fixed

- **ERC-4337 unwrapping and offline signature verification in [`scripts/recovery/`](scripts/recovery/).** [`scripts/recovery/chain.py`](scripts/recovery/chain.py) unwraps EntryPoint v0.7 `handleOps` and `handleAggregatedOps` transactions, filters out inner user operations whose `UserOperationEvent.success` is `false`, and isolates malformed calldata (`MalformedCalldataError`) during candidate discovery; [`scripts/recovery/crypto.py`](scripts/recovery/crypto.py), [`scripts/recovery/signatures.py`](scripts/recovery/signatures.py), and [`scripts/recovery/slh.py`](scripts/recovery/slh.py) verify classical and `GlauxBirthPq` / `kind = 4` signatures offline in `validate_descriptor`, support interleaved `BIRTH -> SEL_PQ_CERT -> REPLACE` reserve rotations (`pq_changes`), and align `check_commitment` with `v0.3.0` (`73/73` unit tests + `1/1` live two-chain Anvil E2E).
- **PQB kit `Discover` event parity.** [`test/pq/PqbKit.sol`](test/pq/PqbKit.sol) now accumulates 2-topic `Discover(bytes32 indexed slotHash)` logs on birth and `REPLACE`/`ADD` transitions in `_birthReplay`, `_finishUpdate`, and `_declaredEvents`, matching on-chain emission and the Python oracle.
- **Build documentation sync.** [`BUILDING.md`](BUILDING.md) aligns its test exclusion commands with [`.github/workflows/ci.yml`](.github/workflows/ci.yml) and documents `.github/tools/run_branch_coverage.py`.

## [0.2.0] - 2026-12-07

**Summary:** Adds indexed `Discover` account discovery, readable EIP-712 typed data for key kind `4`, post-MIGRA ERC-4337/ERC-1271 forwarding, EIP-7702 module blocking, `P256_SOFT_HASH` pinning, and the Osaka `2^24` MIGRA gas grid.

Pre-canonical hardening release with a new `src/` bytecode tree and `codehash.lock` (`canonical: false`). Constructor code-hash literals change to `COLD_HASH = 0x3276a531791a6d70ec3fcc6d6f95d32509fa4983b24b3a621f974936ae07e274` and `CHECKS_HASH = 0xe639bc5ded00cf56afc60607944d503cab7afe177ee2b85fff55dc3986ea1d8a`, and constructors pin `P256_SOFT_HASH = 0x861fcab33b8882c3e9d109fdeaf29d2c8b62a06079561b1c0b106c1ce04575f4`. **Unaudited; runs in the local test bench only (`COLD_HASH`/`CHECKS_HASH` bind test-world addresses); do not use with real funds.**

### Added

- **Indexed account discovery.** `event Discover(bytes32 indexed slotHash)` (`LOG2`) is emitted `n` times at birth, after `Configured`, and once after `KeyChanged` for each curve key installation (`REPLACE` or `ADD`; never for `REMOVE` or reserve fingerprints) ([Specification §7.9](docs/spec/spec-part-03.md#79-recovery), [§7.10](docs/spec/spec-part-03.md#710-errors-and-events)). [`scripts/recovery/`](scripts/recovery/) adds authenticated single-key discovery: every `Discover` emitter is an untrusted candidate, accepted only if, at one fixed block `B`, its code equals the 52-byte clone runtime of the canonical `GlauxAccount`, its state word has `ANCHORED` set and `MODE_PQ` clear, and the slot hash occupies a seat of the active configuration reconstructed from the account's own events. This rejects spoofed emitters, module-emitted logs after `MIGRA`, and keys that were later replaced or removed.
- **Readable EIP-712 typed data for `kind = 4`.** `SECP256K1_EIP712` signers sign flat, role-specific structs (`GlauxBirth`, `GlauxConfig`, `GlauxConfigVote`, `GlauxReserveConfigVote`, `GlauxSpendVote`, `GlauxUserOpVote`, `GlauxMessageVote`) under the chainless `Glaux` / `1` domain ([Specification §5.2](docs/spec/spec-part-02.md#52-key-types), [§5.7](docs/spec/spec-part-02.md#57-signature-domains)).
- **Osaka gas-cap grid and vectors.** The full 45-cell `(k, q)` grid under the Osaka `2^24` EIP-7825 transaction gas cap in `test/migra/MigraCapGrid2p24.t.sol`, backed by 61 deterministic SLH-DSA vector files.
- **CI gates.** `check_checks_hash.py --pre-canonical` (hardened), Prague/Osaka bytecode identity of the 11 locked contracts in `codehash.lock`, strict Osaka EIP-170 size checks in `test/size/GlauxSize.t.sol`, a dedicated `-vvv` step for the two return-guard trace tests, and a `tree_scan.py` scan of the tracked tree in [`.github/workflows/ci.yml`](.github/workflows/ci.yml).

### Changed

- **`MODE_PQ` selective forwarding.** After `MIGRA`, ERC-4337 (`validateUserOp`, `execute4337`) and ERC-1271 (`isValidSignature`) delegate to the pinned post-quantum module when it is admissible; without one they return `1`, revert with `NoModule()`, and return `0xffffffff` respectively ([Specification §5.10](docs/spec/spec-part-02.md#510-dispatch-and-standard-interfaces), [§6.5](docs/spec/spec-part-02.md#65-spending-after-migra)).
- **Software P-256 verifier pin and precompile probe.** The `GlauxAccount` and `GlauxCold` constructors (and `GlauxChecks`) require `EXTCODEHASH(P256SoftVerifier) == P256_SOFT_HASH`. After a rejection by `0x100`, a known valid vector must be accepted and its bit-flipped digest (`PV_H ^ 1`) refused before `0x100` counts as present ([Specification §5.1](docs/spec/spec-part-02.md#51-components-and-addresses), [§5.2](docs/spec/spec-part-02.md#52-key-types)).
- **Runtime sizes.** `GlauxAccount` 21,040 B (initcode 21,622 B), `GlauxChecks` 18,019 B (initcode 18,301 B), `GlauxCold` 15,679 B (initcode 15,999 B), `GlauxEntry` 5,428 B, `GlauxSlhVerifier` 2,058 B, `P256Verifier` 3,470 B.
- **Specification and guides.** Typehash count is now 19 operational typehashes plus `DOMAIN_TYPEHASH` in bytecode. SDK guidance recommends atomic one-transaction birth plus `SEL_MIGRA` through `GlauxEntry` when migrating an untouched copy, and at least `m >= 2` post-quantum fingerprints at birth ([docs/client-guidance.md](docs/client-guidance.md)). Status banners and supported-version notices now reference `v0.2.0`.

### Removed

- The blind `GlauxAuthorize(bytes32 digest)` wrapper (`AUTHORIZE_TYPEHASH`) for `kind = 4`; a signature over it now fails with `BadAuth()`.

### Security

- **EIP-7702 module guard.** `GlauxAccount._forwardIfAdmissible` never delegates to a module whose code starts with the EIP-7702 delegation designator `0xef0100`, whose code hash does not identify the code a `DELEGATECALL` would run ([Specification §5.10](docs/spec/spec-part-02.md#510-dispatch-and-standard-interfaces)).

## [0.1.2] - 2026-12-06

**Summary:** Adds the recovery walkthrough, verification matrix, independent recovery CLI prototype, long-history replay curves, two-chain comparative fixtures, and documentation consistency CI gates (`src/` unchanged).

Documentation, independent recovery tooling, comparative evidence, and CI maintenance pre-release (`src/` bytecode tree and `codehash.lock` identical to `v0.1.0` and `v0.1.1`). **Unaudited; runs in the local test bench only (`COLD_HASH`/`CHECKS_HASH` bind test-world addresses); do not use with real funds.**

### Added

- Added [docs/recovery-walkthrough.md](docs/recovery-walkthrough.md) (chronological creation, phone/cloud loss, independent recovery via two sequential `REPLACE` transitions, untouched-network recovery, and failure boundaries) and [docs/evidence.md](docs/evidence.md) (public verification matrix `E1`–`E12`, CI exclusions, and open empirical questions) (#13).
- Added the optional Independent Exit Profile and versioned recovery descriptor guidance in [docs/client-guidance.md](docs/client-guidance.md#optional-independent-exit-profile-and-recovery-descriptor), the untouched-network comparative scenario (Sequence v3, standard Safe, Coinbase Smart Wallet) in [docs/comparison.md](docs/comparison.md#common-untouched-network-recovery-scenario), and expanded recovery/ownership answers in [docs/faq.md](docs/faq.md) (#13).
- Added an independent recovery CLI prototype (`E2`–`E4`) and v1 recovery descriptor tooling in [`scripts/recovery/`](scripts/recovery/) (#15).
- Added theme-aware flared vector GLAUX wordmark and hero assets in [`docs/assets/`](docs/assets/) (#16, #18).
- Added long-history replay cost curve benchmarks (`E9`) in [`test/E9ReplayCurve.t.sol`](test/E9ReplayCurve.t.sol) and [docs/replay-cost-curve.md](docs/replay-cost-curve.md) (#17).
- Added reproducible out-of-tree comparative untouched-network recovery fixtures (`E8`, [Issue #14](https://github.com/glaux-eth/glaux/issues/14)) in [`scripts/e8/`](scripts/e8/) and live two-chain local Anvil results in [docs/e8-comparative-fixtures.md](docs/e8-comparative-fixtures.md) across pinned Glaux `v0.1.1`, Sequence v3 (`e20df65d`), Safe `v1.5.0`, and Coinbase Smart Wallet `v1.1.0` (#19).
- Added [`.github/tools/check_docs_consistency.py`](.github/tools/check_docs_consistency.py) and its unit/negative test suite in [`.github/tools/test_check_docs_consistency.py`](.github/tools/test_check_docs_consistency.py), wired into [`.github/workflows/ci.yml`](.github/workflows/ci.yml), to enforce single-source status versions (`CHANGELOG.md`), local test-bench disclosures, markdown link and anchor integrity, hyperlinked specification references, zero internal leaks, and factual regression guards (#13).
- Extended [`.github/tools/check_docs_consistency.py`](.github/tools/check_docs_consistency.py) and [`.github/tools/test_check_docs_consistency.py`](.github/tools/test_check_docs_consistency.py) with impersonal third-person documentation voice enforcement (`AUTHOR_VOICE`) and dynamic stale-version detection across body and table status disclosures (`STATUS_PHRASE_VERSION_RE`).

### Changed

- Reordered [`README.md`](README.md) and [docs/overview.md](docs/overview.md) around personal independent ownership (`A+B` everyday vs `C+D` disjoint exit pair, single-device correlation caveat, immediate vs deferred delivery, and recovery preconditions including address/`BirthSegment`), clarified 3-or-4 seat registration at creation vs post-creation `ADD` in [Specification §1.2](docs/spec/spec-part-01.md#12-requirements), and added glossary terms in [docs/glossary.md](docs/glossary.md) (#13).
- Hyperlinked all specification section references (`§...`) across root and `docs/` markdown documents directly to their target sections in [docs/spec/](docs/spec/README.md) (#12).
- Standardized impersonal third-person voice across [docs/whitepaper.md](docs/whitepaper.md) and [docs/comparison.md](docs/comparison.md).
- Updated current pre-release status banners and supported-version notices to `v0.1.2` across public documentation (`src/` and `codehash.lock` unchanged).

### Fixed

- Excluded the Osaka EIP-7951 `P256VERIFY` precompile address (`0x0100`) in `PqbWorldCollisionTest.testFuzz_freeAddressesRecordNoCollision` (`> 0x100` instead of `> 0xff`) so isolated Osaka fuzz runs do not fail on `vm.etch` (#12).

## [0.1.1] - 2026-12-03

**Summary:** Aligns specification errata, signing-domain details, and CI sharding with the `v0.1.0` bytecode (`src/` unchanged).

Documentation, specification errata, and CI maintenance pre-release (`src/` bytecode tree identical to `v0.1.0`). **Unaudited; runs in the local test bench only (`COLD_HASH`/`CHECKS_HASH` bind test-world addresses); do not use with real funds.**

### CI

- Pinned OpenSSL `3.5.10` source verification and parallelized Solidity and sharded Python test jobs in [`.github/workflows/ci.yml`](.github/workflows/ci.yml) (#1).

### Changed

- Clarified configurable eager vs lazy delivery policy, the `updateAndSpend` `255`-update cap, and the four-certificate `MIGRA` limit across docs and normative [§7.4](docs/spec/spec-part-03.md#74-key-replacement-and-deferred-delivery) / [Issue #5](https://github.com/glaux-eth/glaux/issues/5) (#9).
- Hyperlinked all specification references in [`README.md`](README.md) directly to their normative sections in [docs/spec/](docs/spec/README.md) (#10).

### Fixed

- Aligned specification and public documentation with `v0.1.0` bytecode (`src/` unchanged): corrected the `pqSpend` signing domain (`chainId` and expiry bound), ERC-4337 `execute4337` single entry configuration check, partial ERC-1271 revocation semantics on slot changes, `pqSpend` `BadConfig` vs `BadAuth` error precedence, released selector/port/Cold-entry counts (`10` / `8` / `6`, with [§8](docs/spec/spec-part-03.md#8-code-upgrades) `SEL_UPGRADE` marked as future design), local test-bench boundary (`COLD_HASH`/`CHECKS_HASH` test-world literals, no published deployment salts or `script/Deploy.s.sol`), EIP-7702 designator module boundary, SLH-DSA software/paper custody note, and CI test-exclusion disclosures (#10).

## [0.1.0] - 2026-12-03

**Summary:** Initial pre-release of the immutable 2-of-3 / 2-of-4 smart account core, P-256 and Pure SLH-DSA-SHA2-128s verifiers, MIGRA reserve path, independent Python oracle, and normative specification.

First pre-release of the glaux reference implementation. **Unaudited; runs in the local test bench only (`COLD_HASH`/`CHECKS_HASH` bind test-world addresses); do not use with real funds.** Release `v0.1.0` includes account creation with post-quantum fingerprints, MIGRA, post-quantum spending, and integrated verification; see [docs/milestones.md](docs/milestones.md) for what remains open.

### Added

- **Immutable core contracts:** `GlauxAccount` (account implementation), `GlauxCold` (cold-path core runtime), `GlauxChecks` (pure verification core contract), `GlauxEntry` (entry contract for creation inside the first operation, ERC-4337 factory, and ERC-6492 factory design), and 52-byte EIP-1167 minimal proxy clones deployed deterministically with CREATE2 ([Specification §5.1](docs/spec/spec-part-02.md#51-components-and-addresses), [§5.8](docs/spec/spec-part-02.md#58-atomic-creation-with-full-proofs)).
- **2-of-3 and 2-of-4 threshold model:** Equal classical keys with no seed phrase, no key roles, no waiting periods, and no administrator or owner functions; optional fourth key activation and removal requiring two current signatures and a possession proof from the incoming key ([Specification §1.2](docs/spec/spec-part-01.md#12-requirements), [§5.2](docs/spec/spec-part-02.md#52-key-types), [§7.4](docs/spec/spec-part-03.md#74-key-replacement-and-deferred-delivery)–[§7.6](docs/spec/spec-part-03.md#76-fourth-key-addition-and-removal)).
- **Four classical key types:** Raw P-256, WebAuthn P-256 (requiring user presence and user verification), raw secp256k1 (EIP-2098 compact), and secp256k1 with a chain-agnostic EIP-712 envelope (`Glaux` / `1`), combinable in any mix ([Specification §5.2](docs/spec/spec-part-02.md#52-key-types)).
- **P-256 verification:** Network P-256 precompile at `0x100` (EIP-7951 / RIP-7212) with deterministic fallback to the vendored MIT-licensed software P-256 verifier (`P256SoftVerifier`) ([Specification §5.1](docs/spec/spec-part-02.md#51-components-and-addresses), [§5.2](docs/spec/spec-part-02.md#52-key-types)).
- **Multi-network addressing and lazy delivery:** Network-independent constructors (no constructor reads the chain ID), deterministic zero-salt creation commitment, compact canonical calldata grammar with 12 public ABI functions, chain-agnostic configuration changes ordered by change counter, combined key change and spend in one transaction, and permissionless on-chain configuration publication (`publishConfig`) for server-free recovery ([Specification §5.1](docs/spec/spec-part-02.md#51-components-and-addresses), [§5.3](docs/spec/spec-part-02.md#53-configuration-commitment), [§5.6](docs/spec/spec-part-02.md#56-compact-calldata-format), [§5.10](docs/spec/spec-part-02.md#510-dispatch-and-standard-interfaces), [§7.4](docs/spec/spec-part-03.md#74-key-replacement-and-deferred-delivery), [§7.9](docs/spec/spec-part-03.md#79-recovery)).
- **Spending, receiving, and standard interfaces:** Signed call batches (plain `CALL` only, atomic revert, re-entrancy lock, signed per-call minimum call gas), receive-all handling (2,300-gas native transfers, ERC-721 and ERC-1155 hooks, ERC-777 `tokensReceived` without ERC-1820 registration), ERC-4337 support through EntryPoint v0.7 (`0x0000000071727De22E5E9d8BAf0edAc6f37da032`), ERC-1271 off-chain message signatures, and ERC-6492 simulation design ([Specification §5.9](docs/spec/spec-part-02.md#59-receiving-assets), [§7.1](docs/spec/spec-part-03.md#71-native-spending)–[§7.3](docs/spec/spec-part-03.md#73-message-signatures)).
- **Post-quantum reserve and MIGRA:** Pure SLH-DSA-SHA2-128s (FIPS 205, empty context) verifier (`GlauxSlhVerifier`), up to four fingerprints committed at creation into the address and a separate 256-bit post-quantum root, conservative reserve additions below quorum, chain-agnostic post-quantum certificates, user-authorized MIGRA migration to post-quantum-only authorization at the same address, built-in post-quantum spending, and an optional post-quantum module slot ([Specification §5.3](docs/spec/spec-part-02.md#53-configuration-commitment), [§6.1](docs/spec/spec-part-02.md#61-reserve-at-creation)–[§6.7](docs/spec/spec-part-02.md#67-consequences-of-broken-curves), [§7.7](docs/spec/spec-part-03.md#77-post-quantum-certificate-and-conservative-addition)–[§7.8](docs/spec/spec-part-03.md#78-migra-spending-and-module-replacement)).
- **Offline verification baseline and public documentation:** Vendored dependencies, pinned toolchain (Foundry `1.7.1`, `solc 0.8.28` / `0.8.21`, Python `3.12`), reproducible bytecode code-hash lock, independent Python oracle and parity test vectors, CI workflow ([`.github/workflows/ci.yml`](.github/workflows/ci.yml)), English specification ([`docs/spec/`](docs/spec/README.md)), technical guides, threat model ([`docs/threat-model.md`](docs/threat-model.md)), licences overview ([`docs/licences.md`](docs/licences.md)), and public roadmap ([`docs/milestones.md`](docs/milestones.md)).

### Notes and declared limits

- Unaudited reference implementation; runs in the local test bench only; no canonical deployments, published salts, or qualified networks yet.
- The code-update channel is specified but remains inactive in `v0.1.0`.
- The public client kit is outside the first release and remains planned on the public roadmap.
- Specific device compatibility, runtime ERC-4337 bundler acceptance of P-256 validation, and end-to-end ERC-6492 checks are not yet verified.
- Formal post-quantum proofs and quorum-independence proof obligations for correlated or third-party keys remain declared work in [docs/milestones.md](docs/milestones.md).

[Unreleased]: https://github.com/glaux-eth/glaux/compare/v0.15.0...HEAD
[0.15.0]: https://github.com/glaux-eth/glaux/compare/v0.14.0...v0.15.0
[0.14.0]: https://github.com/glaux-eth/glaux/compare/v0.13.0...v0.14.0
[0.13.0]: https://github.com/glaux-eth/glaux/compare/v0.12.0...v0.13.0
[0.12.0]: https://github.com/glaux-eth/glaux/compare/v0.11.0...v0.12.0
[0.11.0]: https://github.com/glaux-eth/glaux/compare/v0.10.0...v0.11.0
[0.10.0]: https://github.com/glaux-eth/glaux/compare/v0.9.0...v0.10.0
[0.9.0]: https://github.com/glaux-eth/glaux/compare/v0.8.0...v0.9.0
[0.8.0]: https://github.com/glaux-eth/glaux/compare/v0.7.0...v0.8.0
[0.7.0]: https://github.com/glaux-eth/glaux/compare/v0.6.0...v0.7.0
[0.6.0]: https://github.com/glaux-eth/glaux/compare/v0.5.0...v0.6.0
[0.5.0]: https://github.com/glaux-eth/glaux/compare/v0.4.0...v0.5.0
[0.4.0]: https://github.com/glaux-eth/glaux/compare/v0.3.0...v0.4.0
[0.3.0]: https://github.com/glaux-eth/glaux/compare/v0.2.0...v0.3.0
[0.2.0]: https://github.com/glaux-eth/glaux/compare/v0.1.2...v0.2.0
[0.1.2]: https://github.com/glaux-eth/glaux/compare/v0.1.1...v0.1.2
[0.1.1]: https://github.com/glaux-eth/glaux/compare/v0.1.0...v0.1.1
[0.1.0]: https://github.com/glaux-eth/glaux/releases/tag/v0.1.0
