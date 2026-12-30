# Glaux assurance status for the v0.14.0 milestone

The [v0.14.0 checklist](milestones.md#v0140-milestone) tracks the `v0.14.0` release and remaining pre-mainnet qualification work. See the [README](../README.md#status) for the current release. [Issue #6](https://github.com/glaux-eth/glaux/issues/6) covers pre-audit assurance, including extended test campaigns and the independent audit. The [verification matrix](evidence.md#verification-matrix) lists the evidence still needed before mainnet use.

## A. Local and CI checks

Follow [BUILDING.md](../BUILDING.md#build-the-full-tree) to install the prerequisites, fetch the pinned `account-abstraction` dependency, build both profiles and install the locked Python packages. For the SDK, run `npm --prefix sdk ci --ignore-scripts` while online. Run the checks below offline from the repository root. [Pull request CI](../.github/workflows/ci.yml) covers bytecode, Solidity, Python and the SDK with [documented exclusions](evidence.md#current-ci-scope-and-exclusions).

The [`v0.11.0` measurements](evidence.md#v0110-module-and-client-evidence) cover bytecode identity, branch coverage and SDK tests. Running the commands on a later checkout checks that revision. Test counts can change.

| Check | Evidence or configuration | Reproduce |
|---|---|---|
| Core contracts | Six contracts: `v0.6.0` (`d7dfcb46`) deployed on four Sepolia testnets; `v0.15.0` candidate rotates `GlauxAccount`, `GlauxCold`, and `GlauxEntry` (see [pre-canonical v1 decisions](adr-pre-canonical-v1.md#3-v0150-core-cut)). [`codehash.lock`](../codehash.lock) pins 50 entries (41 at `v0.11.0`, plus `StarkBatchAggregatorV2`, `GlauxActivation`, `GlauxStagioniEscrow`, `GlauxDefiSessionValidator`, four capability fragment entries, and `GlauxCoa7579Validator`), all `canonical: false`. | `.venv/bin/python scripts/tools/codehash_lock.py --check --out cache/codehash-default` |
| Prague and Osaka bytecode | The `v0.11.0` snapshot recorded matching creation and runtime bytecode for all 41 entries. The command compares the build artifacts for the current checkout, whose lock pins 50 entries. | `.venv/bin/python scripts/tools/profile_bytecode_identity.py --a cache/codehash-default --b cache/codehash-osaka` |
| Differential tests against the Python oracle | 15,057 vectors across 64 parity files | `forge test --offline --match-path 'test/parity/ParityRead.t.sol'` |
| SLH-DSA differential and NIST ACVP tests | Included in the CI Solidity runs | `forge test --offline --match-path 'test/slh/*.t.sol'` |
| Prague branch coverage | 1,217/1,217 LCOV branches outside inline assembly across 31 executable `src/` files at `v0.11.0` | `.venv/bin/python -B .github/tools/run_branch_coverage.py` |
| Mutation catalog | 153 targets, including 115 mutants across 26 module sources | `.venv/bin/python -B scripts/tools/run_mutation_campaign.py --scope all --check-catalog` |
| Seeded fuzzing ([#6](https://github.com/glaux-eth/glaux/issues/6)) | The default per fuzz test is 1,024 runs locally and on manual dispatch, 2,048 on pushes to `main` or `v*` tags, and 4,096 on the nightly schedule. Inline overrides can change these counts. | `.venv/bin/python -B scripts/tools/run_seeded_fuzz.py` |
| Python suites | Run in four CI shards | `.venv/bin/python -m pytest scripts test/tools .github/tools -q -rs` |
| TypeScript SDK | 1,098 tests across 71 suites at `v0.11.0` | Run the [typecheck, build and test steps](../BUILDING.md#build-and-test-the-typescript-sdk). |
| Four-Sepolia deployment records | Six shared `CREATE2` addresses on chains `11155111`, `421614`, `84532` and `11155420`, dated 2026-12-17 | `python3 -I -S -B scripts/tools/verify_v012_release_readiness.py` |

**Compiler target.** The [default](../foundry.toml) and [Osaka](../foundry.osaka.toml) profiles both set `evm_version = "prague"`. Osaka changes only the execution fork, code size limit and isolation. The compiler target excludes Osaka’s `CLZ` instruction. The [identity check](../scripts/tools/profile_bytecode_identity.py) compares bytecode without counting opcodes.

**Fuzz campaigns.** Local, push and manual runs derive their default seed from the commit. The nightly workflow also includes the run ID in the seed. Push, scheduled and manual CI runs all pass `--include-invariants` on both profiles. Invariant runs and depth follow Foundry settings and inline overrides. Manual dispatch accepts a fuzz run count and a seed. CI retains reports and any failure artifacts for 90 days. The job summary records the commit, seed and per-profile counts when a report is available. [Local runner](../scripts/tools/run_seeded_fuzz.py) · [CI workflow](../.github/workflows/fuzz-assurance.yml) · [Long campaigns remain open](milestones.md#before-any-mainnet-use)

**Deployment records.** The [readiness check](../scripts/tools/verify_v012_release_readiness.py) compares committed deployment records with the manifest offline only; because it does not inspect published proof bundles or npm registry state, its default output reports all five operator items as `operator-live-pending`. The published [#46 recovery bundle](#published-testnet-proofs) and [#47 probe bundle](#published-testnet-proofs) appear directly below, and `@glaux-eth/sdk` `0.12.0` shipped on npm (`latest` and `alpha` dist-tags; publication of `0.14.0` to npm remains pending); see the [testnet qualification checklist](milestones.md#testnet-qualification-checklist) for the full item-by-item breakdown. [Live verification](multichain.md#verify-the-records-and-runtime-code) needs an RPC endpoint.

### Published testnet proofs

- **[Issue #46 recovery bundle](proofs/issue-46/README.md).** After a simulated loss of `A+B`, `C+D` replaced both keys on Ethereum Sepolia. One Arbitrum Sepolia transaction then created the account, applied both changes and spent with `E+F`. All signers were software keys in one environment.
- **[Issue #47 probe bundle](proofs/issue-47/live-v060-matrix.md).** Deployless ERC-6492 checks returned `valid` on all four networks. Of eight network and bundler pairs, six returned verification gas below 500,000. On Ethereum Sepolia, one returned 714,172 and the other returned an error. The probes submitted no UserOperations. Mempool admission, inclusion and deployed third-party verifiers remain untested.

Run both checks from the repository root to verify the #46 bundle offline.

```sh
(cd docs/proofs/issue-46 && shasum -a 256 -c SHA256SUMS.txt)
python3 -I -S -B scripts/tools/verify_recovery_proof.py \
  --bundle docs/proofs/issue-46/proof.json \
  --manifest deploy/glaux-k1-testnet-candidate.json --offline
```

## B. Independent External Audit (Open / Pending Funding)

**The contracts are unaudited.** Every lock entry and deployment record has `canonical: false`. The core will not be deployed to mainnet before an external audit. No audit date is set. [Audit status and mainnet policy](../SECURITY.md#audit-status-and-mainnet-policy)

| Proposed audit | Scope | Size | Status |
|---|---|---|---|
| A | [`slh-dsa-verifier`](https://github.com/glaux-eth/slh-dsa-verifier), the standalone SLH-DSA-SHA2-128s verifier | [`src/GlauxSlhVerifier.sol`](../src/GlauxSlhVerifier.sol) has 120 SLOC in this checkout (158 lines minus 5 blank and 33 comment-only lines). | Open, pending funding |
| B | Six Glaux core contracts (`v0.6.0` deployed / `v0.15.0` candidate) | Runtime bytes ([`v0.6.0`](evidence.md#candidate-contract-sizes) / `v0.15.0` `out/`): `GlauxAccount` 22,956 / 22,948, `GlauxChecks` 21,687, `GlauxCold` 20,794 / 20,775, `GlauxEntry` 6,250, `P256Verifier` 3,470, `GlauxSlhVerifier` 2,058 | Open, pending funding |

The opt-in contracts in `src/modules/` and `src/upgrades/` are outside both proposed audits and need their own review. [Core audit scope](adr-pre-canonical-v1.md#5-supported-scope-and-erc-777-reception)

## C. Deferred work and pre-mainnet checks

| Topic | Work outside the frozen v1 core | Still required before mainnet |
|---|---|---|
| Post-quantum research [#7](https://github.com/glaux-eth/glaux/issues/7) | Post-v1 research includes a [`leanSPHINCS` backend](pq-stark-aggregator-spec.md#leansphincs-qualification-gates) once parameters stabilize. | Qualify `MIGRA` and post-migration spending with real reserve signers across testnets. [Verification matrix](evidence.md#verification-matrix) |
| Gas and calldata [#8](https://github.com/glaux-eth/glaux/issues/8) | Core optimizations are deferred until after the audit. | Measure live rollup data fees and replay costs including creation on an untouched copy. [Verification matrix](evidence.md#verification-matrix) |
| Interoperability study [#44](https://github.com/glaux-eth/glaux/issues/44) | The study closed with SDK hash helpers for EntryPoint v0.8/v0.9 and [local ERC-7579 tests](erc7579-interop.md#offline-harness-and-upstream-deployments). Newer on-chain EntryPoints and broader third-party module support are outside the frozen core. | Qualify live bundler admission and inclusion for EntryPoint v0.7 ([#4](https://github.com/glaux-eth/glaux/issues/4), [#47](https://github.com/glaux-eth/glaux/issues/47)). |

**Physical devices ([#26](https://github.com/glaux-eth/glaux/issues/26)).** The [hardware matrix](device-testing.md#hardware-qualification-matrix) lists two Safari passkey rows (MacBook Pro and iPhone 15 Pro) as `founder-verified` for WebAuthn only. The other six rows remain `untested`. Physical qualification remains a [pre-mainnet requirement](milestones.md#other-work-before-mainnet).
