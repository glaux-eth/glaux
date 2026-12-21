# Glaux v0.13.0 assurance status

This ledger separates the checks anyone can rerun from this repository, the external audit that has not happened, and the work deferred until after v1. It covers the split tracked in [Issue #6](https://github.com/glaux-eth/glaux/issues/6). Test scope and exclusions are in [evidence](evidence.md), and release status is in the [README](../README.md#status).

## A. Local & CI Assurance (Completed, Reproducible Offline)

Setup needs the network once, to install the pinned toolchain and packages and to fetch the pinned `account-abstraction` test dependency. The commands below then run offline from the repository root, after the two full builds in [BUILDING.md](../BUILDING.md#build-the-full-tree). [CI](../.github/workflows/ci.yml) runs the bytecode, Solidity, Python and SDK checks on every pull request. Counts come from the [`v0.11.0` evidence](evidence.md#v0110-module-and-client-evidence), the latest recorded full run.

| Check | Recorded result | Reproduce |
|---|---|---|
| Frozen core | Six contracts frozen at `v0.6.0` (`d7dfcb46`). [`codehash.lock`](../codehash.lock) pins 41 entries, all `canonical: false`. | `.venv/bin/python scripts/tools/codehash_lock.py --check --out cache/codehash-default` |
| Prague and Osaka bytecode | 41/41 entries identical. Both profiles compile with `evm_version = "prague"`, so the compiler cannot emit the Osaka `CLZ` opcode (`0 CLZ` by compiler target, not by a recorded opcode scan). | `.venv/bin/python scripts/tools/profile_bytecode_identity.py --a cache/codehash-default --b cache/codehash-osaka` |
| Differential tests against the Python oracle | 15,057 vectors across 64 parity files | `forge test --offline --match-path 'test/parity/ParityRead.t.sol'` |
| SLH-DSA differential and NIST ACVP tests | Included in the CI Solidity runs | `forge test --offline --match-path 'test/slh/*.t.sol'` |
| Branch coverage | 1,217/1,217 LCOV branches outside inline assembly, across 31 `src/` files | `.venv/bin/python -B .github/tools/run_branch_coverage.py` |
| Seeded fuzzing ([#6](https://github.com/glaux-eth/glaux/issues/6)) | 1,024 runs per test by default on both profiles. The seed derives from the Git commit unless supplied. | `python -B scripts/tools/run_seeded_fuzz.py` |
| Python suites | Run in four CI shards | `.venv/bin/python -m pytest scripts test/tools .github/tools -q -rs` |
| TypeScript SDK | 1,098 tests across 71 suites at `v0.11.0` | [SDK build and test commands](../BUILDING.md#build-and-test-the-typescript-sdk) |
| Four-Sepolia deployment records | Six shared `CREATE2` addresses on chains `11155111`, `421614`, `84532` and `11155420`, dated 2026-12-17 | `python3 -I -S -B scripts/tools/verify_v012_release_readiness.py` |

The [seeded fuzz workflow](../.github/workflows/fuzz-assurance.yml) runs nightly and on demand, and prints the commit, seed and per-profile counts in its job summary. No long-campaign result is committed here, so long campaigns [remain open](milestones.md#before-any-mainnet-use).

The deployment check compares committed records with the manifest and makes no RPC calls. [Live verification commands](multichain.md#verify-the-records-and-runtime-code) need an endpoint.

### Published testnet proofs

- **[Issue #46 recovery bundle](proofs/issue-46/README.md).** After a simulated loss of `A+B`, `C+D` replaced both keys on Ethereum Sepolia. One Arbitrum Sepolia transaction then created the account, applied both changes and spent with `E+F`. All signers were software keys in one environment.
- **[Issue #47 probe bundle](proofs/issue-47/live-v060-matrix.md).** Deployless ERC-6492 checks returned `valid` on all four networks. Gas estimates succeeded for seven of eight network and bundler pairs. Ethereum Sepolia exceeded the 500,000 verification-gas limit. The probes submitted nothing, so they show neither mempool admission nor inclusion.

Verify the #46 bundle offline:

```sh
(cd docs/proofs/issue-46 && shasum -a 256 -c SHA256SUMS.txt)
python3 -I -S scripts/tools/verify_recovery_proof.py \
  --bundle docs/proofs/issue-46/proof.json \
  --manifest deploy/glaux-k1-testnet-candidate.json --offline
```

## B. Independent External Audit (Open / Pending Funding)

**The contracts are unaudited.** Every lock entry and deployment record has `canonical: false`. The core will not be deployed to mainnet before an external audit. No audit date is set. [Audit status and mainnet policy](../SECURITY.md#audit-status-and-mainnet-policy)

| Lot | Scope | Size | Status |
|---|---|---|---|
| A | [`slh-dsa-verifier`](https://github.com/glaux-eth/slh-dsa-verifier), the standalone SLH-DSA-SHA2-128s verifier package | 127 SLOC (package figure, counted outside this checkout) | Open, pending funding |
| B | Six Glaux core contracts frozen at `v0.6.0` | [Runtime bytes](evidence.md#candidate-contract-sizes): `GlauxAccount` 22,956, `GlauxChecks` 21,687, `GlauxCold` 20,794, `GlauxEntry` 6,250, `P256Verifier` 3,470, `GlauxSlhVerifier` 2,058 | Open, pending funding |

The opt-in contracts in `src/modules/` and `src/upgrades/` are outside both lots and need their own review. [Core audit scope](adr-pre-canonical-v1.md#5-supported-scope-and-erc-777-reception)

## C. Deferred Post-v1 Scope (`post-v1`)

| Issue | Deferred work | Still required before mainnet |
|---|---|---|
| [#7](https://github.com/glaux-eth/glaux/issues/7) | `leanSPHINCS` L0 backend | Real-signer and multi-testnet `MIGRA` qualification, listed under the same issue in the [verification matrix](evidence.md#verification-matrix) |
| [#8](https://github.com/glaux-eth/glaux/issues/8) | Rollup calldata optimizations | Live rollup data-fee measurements, listed under the same issue in the [verification matrix](evidence.md#verification-matrix) |
| [#44](https://github.com/glaux-eth/glaux/issues/44) | Third-party EntryPoint v0.8/v0.9 and ERC-7579 interoperability | Bundler qualification for EntryPoint v0.7, the version the core uses ([#4](https://github.com/glaux-eth/glaux/issues/4)) |

**Physical devices ([#26](https://github.com/glaux-eth/glaux/issues/26)).** This is a separate track that depends on hardware reports. Every configuration is still `untested`, and qualification stays on the [pre-mainnet list](milestones.md#other-work-before-mainnet). [Device testing](device-testing.md) has the protocol and current results.
