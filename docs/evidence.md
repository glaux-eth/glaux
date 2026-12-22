# Evidence and qualification status

This page tracks what is specified, what has been exercised in the local test bench, and which real-world demonstrations and measurements are still required before claiming production readiness.

Release `v0.12.0` (2026-12-18) uses the frozen `v0.6.0` core (`d7dfcb46`). The core went live on [four Tier 1 testnets](multichain.md#live-tier-1-testnets-v060-pre-canonical-candidate-canonical-false) on 2026-12-17 with `canonical: false`, and `@glaux-eth/sdk` `0.12.0` is published on npm (`npm install @glaux-eth/sdk`, `latest` and `alpha` dist-tags; initially published under `alpha` on 2026-12-21 and promoted to `latest` on 2026-12-22). Full release qualification remains open. [Operator acceptance and publication items](milestones.md#v0120-testnet-milestone)

The [Issue #47 probes](pq-aa-matrix.md) on 2026-12-21 found ERC-4337 birth estimates below 500,000 gas on Base, Arbitrum and OP Sepolia. On [Ethereum Sepolia](proofs/issue-47/live-v060-11155111.json), Pimlico estimated `714,172` gas for raw P-256 and Candide returned `AA13`. Deployless ERC-6492 verification passed on all four. Funded submission and inclusion remain untested.

See the [historical deployment record](#public-testnet-candidate-deployment-canonical-false) for the 2026-12-10 broadcasts of `v0.4.0`.

## Evidence levels

| Level | Meaning |
|---|---|
| **Specified** | Defined in the normative [Specification](spec/README.md) for the `v0.12.0` candidate with its frozen `v0.6.0` core. |
| **Exercised in local test bench** | Compiled and tested in Foundry/Python with constructor pins that bind the deterministic NICK CREATE2 addresses of a testnet-qualification candidate (`deploy/glaux-k1-testnet-candidate.json`; `codehash.lock` records `canonical: false`; this is not a canonical deployment), subject to documented CI exclusions. |
| **Reproduced independently** | Demonstrated end to end from a clean environment by a separately implemented client or external comparison fixture with pinned commit and inputs. |
| **Qualified on real devices/networks** | Measured and verified on real commercial signing hardware, public networks, and bundlers under the release qualification criteria ([Specification §4.4](spec/spec-part-01.md#44-network-and-release-qualification), [§9](spec/spec-part-03.md#9-device-compatibility)). |

## Verification matrix

Every acceptance item below states a core protocol or ownership claim, the test required to prove it, and its recorded qualification status. Failed or partial configurations are recorded openly alongside passing ones.

| Claim to establish | Required test protocol and preconditions | Recorded qualification status |
|---|---|---|
| Daily mobile convenience and real prompts | Enroll a device-bound P-256 key and a synchronized passkey; record actual OS prompts, confirmation counts, supported OS versions, and observed failure modes. | Open (unverified on real devices) |
| Reversible dependency (`A+B` to `C+D` exit) | Create a 4-key account, spend with `A+B`, lose access to `A`, `B`, and the original app, recover with `C+D` in a separately written client, execute two sequential `REPLACE` transitions, and spend from the same address. | Independent local CLI prototype (`scripts/recovery/`, zero oracle imports) with EntryPoint v0.7 unwrapping and offline signature verification exercised on two local Anvil instances (`v0.3.0`: `73/73` unit tests and `1/1` live two-chain Anvil E2E pass); a software-signer exit across Ethereum Sepolia and Arbitrum Sepolia is published in [docs/proofs/issue-46/](proofs/issue-46/README.md) ([Issue #46](https://github.com/glaux-eth/glaux/issues/46)); real-device exit and additional networks remain pending ([Issue #26](https://github.com/glaux-eth/glaux/issues/26)) |
| Future-network continuity | Retire initial keys after two valid rotations; initialize and operate an untouched eligible network (including receive-only deposits) using `BirthSegment` and signed history without retired private keys. | Local two-chain Anvil E2E test (including pre-creation receive-only deposit via `scripts/recovery/`) passes, and a software-signer demonstration across Ethereum Sepolia and virgin Arbitrum Sepolia is published in [docs/proofs/issue-46/](proofs/issue-46/README.md) ([Issue #46](https://github.com/glaux-eth/glaux/issues/46)); broader multi-testnet cost measurements and physical-device runs remain pending ([Issue #3](https://github.com/glaux-eth/glaux/issues/3), [Issue #26](https://github.com/glaux-eth/glaux/issues/26)) |
| Recovery without app backup (known vs unknown address) | For known-address recovery, delete app-local storage and keep the [recovery descriptor](client-guidance.md#optional-independent-exit-profile-and-recovery-descriptor) and chain data. For unknown-address discovery, also withhold the descriptor, address and creation data, then measure the full-chain log scan and validate candidate clones. | Event-indexing decision closed in `v0.2.0`: a hybrid account emits indexed `Discover(slotHash)` once per birth seat and once per `REPLACE`/`ADD` installation; a native `n = 0` account emits none and is recovered only from its address, `BirthSegment`, or descriptor ([Specification §7.10](spec/spec-part-03.md#710-errors-and-events)). The local CLI prototype (`glaux.recovery-descriptor.v1`, descriptor recovery through an RPC proxy that simulates pruned `eth_getLogs`, and curve-key discovery by `[DISCOVER_TOPIC, slotHash]`) enforces the authenticated client procedure of [Specification §7.9](spec/spec-part-03.md#79-recovery): exact clone runtime, `ANCHORED` set and `MODE_PQ` clear, and a configuration rebuilt from signed birth and update calldata (offline signature verification) holding the queried key in a current seat, all read at one pinned block. The live two-chain Anvil E2E (`1/1` pass) includes a contract that emits forged `Discover` logs and is rejected. Live public-network scan measurements and pruned-RPC historical mainnet probes remain pending ([Issue #5](https://github.com/glaux-eth/glaux/issues/5)) |
| Credential and RP ID portability | Test platform passkeys and roaming FIDO2 keys (via CTAP with the original RP ID) after removing the original app and domain; publish passing and failing authenticator profiles separately. | Open (unverified on real authenticators; [Issue #5](https://github.com/glaux-eth/glaux/issues/5)) |
| Immediate vs deferred delivery | Test immediate delivery and delayed catch-up of classical blocks (`config`, `updateAndSpend`) and reserve certificates (`pqCert`, or leading `MIGRA` certificates) across multiple networks, including interrupted delivery and resume; verify exact per-network cutoff of old keys. | Contract behavior tested locally; ordered classical catch-up across Ethereum Sepolia and Arbitrum Sepolia with software signers is published in [docs/proofs/issue-46/](proofs/issue-46/README.md) ([Issue #46](https://github.com/glaux-eth/glaux/issues/46)); reserve certificate catch-up, interrupted-resume drills, and broader multi-testnet cost measurements remain pending ([Issue #3](https://github.com/glaux-eth/glaux/issues/3), [Issue #7](https://github.com/glaux-eth/glaux/issues/7)) |
| Submitter and RPC independence | Execute native and recovery transactions through alternative RPC endpoints and submitters (no project backend), including native batch gas reimbursement and token-only recovery funding. | Contract path tested locally; live endpoint tests pending ([Issue #4](https://github.com/glaux-eth/glaux/issues/4)) |
| Honest comparative fixtures | Compare three-key sequential retirement and four-key simultaneous loss across glaux, Sequence v3, Safe and Coinbase Smart Wallet. | [Isolated `v0.6.0` recovery](e8-comparative-fixtures.md#isolated-chain-b-recovery) covers both Chain B transactions on Prague and Osaka. The [historical two-chain run](e8-comparative-fixtures.md#measurement-setup-and-accounting-boundary) covers Chain A reconstruction and the pinned peers. Full two-chain reruns, public testnet costs, rollup fees, passkey comparators and external Safe fork tests remain open. |
| Long-history replay cost curve | Measure calldata size, gas, rollup L1 data fees, and transaction splitting for `1`, `10`, `50`, `100`, and `255` rotations on an untouched copy (both with `0x100` and `P256SoftVerifier`), plus recovery without archive nodes. | Local Foundry calldata, execution-gas, EIP-7623 floor, and multi-tx split curves (`k` = `1`–`255`) measured on Prague (`P256SoftVerifier`) and Osaka (`0x100`) on an already-anchored clone in [`replay-cost-curve.md`](replay-cost-curve.md); birth cost on an untouched copy (`BirthSegment`), live rollup L1 data fees, and public-network archive-free recovery remain open ([Issue #8](https://github.com/glaux-eth/glaux/issues/8)) |
| Per-network `MIGRA` and post-quantum continuity | On a reserve with two or more tested SLH-DSA signers, deliver `MIGRA` on one copy while leaving another classical, verify classical rejection (`ecrecover`/`0x100`/ERC-4337/ERC-1271) on the migrated copy, and execute `pqSpend`. | Tested in local test bench; real signer and multi-testnet qualification pending ([Issue #7](https://github.com/glaux-eth/glaux/issues/7)) |
| External assurance and pre-mainnet gates | Resolve excluded mutation coverage (`132` `PqbProps` / `3,262` cases), correlated-key quorum assurance, red-team review, independent external security audit, and the post-audit canonical ceremony (canonical salts, literals, and addresses). | Partially closed; external audit open. All `136` `PqbProps` (`3,262` mutation cases) pass locally once the untracked PQB corpus is generated, while CI still excludes `PqbPropsTest` ([CI scope](#current-ci-scope-and-exclusions)). Pre-audit correlated-key quorum analysis, the `Spec §10.4` `r`-value red-team re-examination (`kept not adopted`), the 10-pair classical matrix, and the stateful honest-oracle invariant suite are published in [`quorum-and-r-value-analysis.md`](quorum-and-r-value-analysis.md) and [`QuorumIndependenceMatrix.t.sol`](../test/assurance/QuorumIndependenceMatrix.t.sol). The independent external security audit and the post-audit canonical ceremony remain open ([Issue #6](https://github.com/glaux-eth/glaux/issues/6)) |
| Unassisted user recovery drill | Observe independent users completing setup, backup export, and recovery drills without developer help; measure completion, errors, and abandonment. | Open |

## v0.11.0 module and client evidence

Local measurements on 2026-12-16 use the production sources at `7363ab6` and include the shared [EIP-7851 detector fixture](../test/vectors/eip7851/detector-cases.json). The [companion Mainnet proof](post-quantum.md#transparent-stark-prover-and-verifier) is a separate verification demo.

| Check | Result |
|---|---|
| [Prague LCOV](#current-ci-scope-and-exclusions) | 100.00% branch coverage (1,217/1,217) across all 31 executable `src/` files. 4,185 tests passed across 382 suites. |
| [Bytecode pins](../codehash.lock) | 41/41 entries match on Prague and Osaka, including creation and runtime bytecode. All have `canonical: false`. |
| [Strict Osaka size suite](../test/size/GlauxSize.t.sol) | 39/39 passed (38 `GlauxSizeTest`, one `Glaux7851SizeTest`). |
| [Mutation catalog](../scripts/tools/run_mutation_campaign.py) | 83 mutants across 19 module sources. The catalog check validates the definitions without running the mutations. |
| [SDK `0.11.0`](sdk.md#development) | Typecheck and builds passed. All 1,098 tests passed across 71 suites. |
| [Detector cases](licences.md#test-only-material-and-exceptions) | All nine cases passed in the SDK and in the [lens suite](../test/modules/eip7851/Glaux7851Lens.t.sol) (6/6 tests on each profile). |

The measured runtimes agree on both profiles. `GlauxClassicalPolicyValidator` uses `24,466 B`, `GlauxCoreReplacementV2` uses `17,989 B`, `GlauxClassicalPolicyModule` uses `16,774 B` and `GlauxPqPolicyModule` uses `14,003 B`.

The mutation catalog expanded to 124 targets after `v0.11.0` (88 module, 29 core, and 7 `GlauxCoreReplacementV2` upgrade targets). Local Foundry runs killed 29/29 core targets and 7/7 `GlauxCoreReplacementV2` upgrade targets, with zero survivors and zero invalid mutants.

## Experimental Poseidon2 verifier

The [on-chain verifier](../src/modules/Poseidon2DeepFriBatchVerifier.sol) accounts for one of the 42 noncanonical [`codehash.lock`](../codehash.lock) entries. The
[vector tests](../test/modules/Poseidon2DeepFriBatchVerifier.t.sol) check two
headers against one target. The [EntryPoint integration](../test/modules/Poseidon2DeepFriIntegration.t.sol)
checks direct verifier rejection and uses a test-only bridge for two successful operations per batch.
See [local size and gas measurements](poseidon2-deep-fri.md#local-measurements).
The verifier added four cases to the [mutation catalog](../scripts/tools/run_mutation_campaign.py),
which remove the OOD, grinding, DEEP fold and Merkle root checks individually.

This non-zero-knowledge preimage proof can expose the witness. It does not
verify SLH-DSA signatures. Never use it alone for authorization.

A separate transparent STARK prover and Solidity verifier now run end to end in
[`glaux-eth/pq-stark-prover`](https://github.com/glaux-eth/pq-stark-prover).
The [Mainnet demo](post-quantum.md#transparent-stark-prover-and-verifier) verified a batch of 128 signatures. The separate [blinded quorum benchmark](post-quantum.md#blinded-quorum-benchmark) in `pq-stark-prover v0.5.1` reports a gas break-even of `t* = 5` signers at the capacity-16 fixture size. With all calldata priced as nonzero and no refund, the modeled transaction costs `4,915,856` gas (`29.3%` of the EIP-7825 cap).

## Same-address EOA migration (draft EIP-7851 and EIP-8151)

The [EOA migration contracts](eip7851-migration.md) account for five noncanonical
entries in [`codehash.lock`](../codehash.lock):
`Glaux7851AccountFactsLens`, `Glaux7851Migration`, `Glaux7851Shell`,
`Glaux7851ShellCode` and `Glaux8151VouchModule`. The suites in
`test/modules/eip7851/` run against a local model of both drafts
(`Eip7851VmHarness.sol`). No network has activated either draft.

| Check | Recorded local result |
|---|---|
| One-transaction migration, two-key reserve (`test_prefixGas`) | `4,112,212` gas, `24.51%` of `16,777,216` |
| Prague and Osaka bytecode of the five new entries | Identical |
| Branch coverage of the three new sources | 100% |
| [Same-address migration mutation catalog](../scripts/tools/run_mutation_campaign.py) | 20/20 targets killed locally (`12` `eip7851-*` and `8` `eip8151-*`; 16/16 in the earlier run plus 4/4 for the `v0.11.0` delta). |
| Strict Osaka sizes ([`GlauxSize`](../test/size/GlauxSize.t.sol)) | Shell `127 B`, anchor clone `52 B` |

## L1→L2 keystore oracles

The local [EIP-170 and EIP-3860 suite](../test/size/GlauxSize.t.sol) deploys the
oracles and their companion contracts through the deterministic deployment proxy.
Prague and Osaka compile the same creation and runtime bytecode. The initcode
sizes below include constructor arguments.

| Component | Runtime (B) | Initcode (B) | LCOV branches |
|---|---:|---:|---:|
| `GlauxKeystoreAnchor` | 9,534 | 10,281 | 39/39 |
| `GlauxL2KeystoreAdapter` | 10,100 | 10,882 | 51/51 |
| `GlauxL1Header` library | 44 | 94 | 16/16 |
| `GlauxOpStackL1StateRootOracle` | 2,537 | 2,692 | 6/6 |
| `GlauxArbitrumL1StateRootOracle` | 2,767 | 3,127 | 13/13 for oracle and pusher |
| `GlauxArbitrumL1BlockHashPusher` | 1,145 | 1,350 | Included with oracle |

Local Prague measurements use `forge test --offline --gas-report --isolate
--match-path test/modules/GlauxL1StateRootOracles.t.sol`. These are maxima among
tested calls with mocked rollup dependencies. They exclude live L1 data fees and
the costs of executing the real Arbitrum Inbox and redeeming a ticket.

| Call | Maximum gas in fixture |
|---|---:|
| OP `cacheL1Origin` | 80,004 |
| Arbitrum `receiveL1BlockHash` | 45,941 |
| Arbitrum `cacheL1Header` | 70,723 |
| Ethereum `pushL1BlockHash` | 34,731 |
| `applyL1CheckpointProof` with either oracle | 337,129 |

Forge, Python and the SDK check the same recorded headers. They cover mainnet
block 20,953,745 (Cancun), mainnet block 26,543,450 (Osaka) and Sepolia block
7,000,000. The generator reconstructs each RLP header and checks the published
block hash. [Recorded headers](../test/vectors/l1-headers/)
[Cancun RPC response](https://hackmd.io/@sp1derca7/eth-bloom)
[Osaka RPC response](https://github.com/rya-sge/access-denied/blob/main/verification/eth-getproof-state-verification-step-by-step/data/block-26543450.json)
[Sepolia RPC response](https://tech-lab.sios.jp/archives/47315)

The local Solidity flows import anchor account and storage proofs through both
oracle implementations. The Anvil generator deploys and enrolls a fixture anchor
and checks `eth_getProof` against its execution header before writing a reusable
fixture. Generating that fixture requires a running local Anvil.
[State proof fixture generator](../scripts/tools/gen_l1_l2_e2e_vector.py)

## v0.10.0 module and client evidence

All 34 [`codehash.lock`](../codehash.lock) entries have identical Prague and Osaka creation and runtime bytecode. The pins are `canonical: false`. The [strict Osaka size suite](../test/size/GlauxSize.t.sol) covers the core and the 19 opt-in entries (18 contracts and `Glaux7851ShellCode`). [Opt-in contracts](overview.md#opt-in-contracts)

| Check | Scope |
|---|---|
| [Mutation campaign](../scripts/tools/run_mutation_campaign.py) | 65 targeted mutants across 15 module sources, including checks that the STARK aggregator and daily validator constructors reject unsupported schemes |
| [Strict Osaka size suite](../test/size/GlauxSize.t.sol) | 33/33 tests (32 `GlauxSizeTest` and 1 `Glaux7851SizeTest`) |
| [TypeScript SDK](sdk.md#development) | 1,054 tests passed across 70 suites |
| [Correlated keys and delayed delivery](../test/assurance/CorrelatedKeyAndDelayedDelivery.t.sol) | Local tests of shared compromise domains and lagging account copies |
| [Sepolia PQ/AA matrix](pq-aa-matrix.md) | 18 birth estimates on `v0.4.0`. All 12 Base and Arbitrum estimates met the gas limit. All six Ethereum estimates exceeded it. Funded submission remains open. |

## v0.8.0 opt-in module evidence

Release `v0.8.0` leaves the six-node core DAG, its constructor pins, and the core entries of [`codehash.lock`](../codehash.lock) unchanged from the [v0.6.0 candidate](#v060-pre-canonical-candidate). The opt-in `src/modules/` suite is expanded and its new or changed entries are locked with `canonical: false`. Every module below is outside the core manifest and exercised only in the local test bench.

The production contract suites in `test/modules/` exercise the code under `src/modules/`. The proof-of-concept suites in `test/pq-daily/` exercise earlier designs with separate mocks and encodings. Their results describe those prototypes only.

The five opt-in contracts play three different roles. `Glaux7579Adapter`, `GlauxPqDailyModule` and `GlauxPqPolicyModule` occupy the account's `MODULE_SLOT` and run by `DELEGATECALL` in the account frame, one at a time. `FalconSessionValidator` is an ERC-7579 validator installed inside the adapter, not in `MODULE_SLOT`. `StarkBatchAggregator` is an external ERC-7766 aggregator called by EntryPoint.

| Component | Local evidence | Recorded qualification status |
|---|---|---|
| `Glaux7579Adapter` `1.1.0` (`setAggregator`, `isAggregatorAuthorized`) | `test/modules/Glaux7579AdapterAggregator.t.sol` and `test/modules/Glaux7579Adapter.t.sol` | The STARK route uses a mock validator. Third-party validator and live bundler admission remain open |
| `FalconSessionValidator` | Exercised through the adapter suites `test/modules/Glaux7579Adapter.t.sol` and `test/modules/Glaux7579AdapterAggregator.t.sol`, and sized in `test/size/GlauxSize.t.sol` | Falcon-512 verifier qualification, audit and network qualification remain open |
| `StarkBatchAggregator` | `test/modules/StarkBatchAggregatorProd.t.sol`, `scripts/tools/test_pq_stark_batch_codec.py` and `sdk/test/cross-language.test.ts` | No transparent STARK verifier, proof program or soundness parameter set is qualified ([qualification before activation](pq-stark-aggregator-spec.md#7-qualification-before-activation)). A separate prover and verifier run end to end in [`glaux-eth/pq-stark-prover`](https://github.com/glaux-eth/pq-stark-prover) ([summary](post-quantum.md#transparent-stark-prover-and-verifier)) |
| `GlauxPqDailyModule` | `test/modules/GlauxPqDailyModule.t.sol` and `sdk/test/pq-daily.test.ts` | The mock aggregator uses a one-byte signature. Real SLH-DSA daily signers, ERC-7562 validation and production budgets remain open |
| `GlauxPqPolicyModule` | `test/modules/GlauxPqPolicyModule.t.sol` and `sdk/test/pq-policy.test.ts` | Audit and network qualification remain open |
| L1→L2 keystore proofs | `scripts/tools/verify_l1_l2_proof.py` with `scripts/tools/test_verify_l1_l2_proof.py` | The offline verifier checks inclusion and checkpoint data. In `v0.11.0`, `GlauxOpStackL1StateRootOracle` and `GlauxArbitrumL1StateRootOracle` authenticate an L1 state root through rollup derivation. Wait for the destination L2 block containing the import to reach finality before relying on the checkpoint. [Finality requirements](l1-l2-keystore-proofs.md#5-what-proves-ethereum-finality) |

### v0.8.0 module sizes

The compiler size report below excludes constructor arguments from both initcode columns. The [strict deployment tests](../test/size/GlauxSize.t.sol) include the arguments and exercise the maximum rule tables of 16 daily rows and 32 policy rows.

| Module | Runtime | EIP-170 margin | Initcode | EIP-3860 margin |
|---|---:|---:|---:|---:|
| `Glaux7579Adapter` `1.1.0` | 22,093 B | 2,483 B | 22,318 B | 26,834 B |
| `FalconSessionValidator` | 10,699 B | 13,877 B | 11,006 B | 38,146 B |
| `StarkBatchAggregator` | 8,859 B | 15,717 B | 9,355 B | 39,797 B |
| `GlauxPqDailyModule` | 14,091 B | 10,485 B | 17,061 B | 32,091 B |
| `GlauxPqPolicyModule` | 13,382 B | 11,194 B | 16,085 B | 33,067 B |

## v0.6.0 pre-canonical candidate

The deployment manifest records the frozen six-node NICK CREATE2 DAG and its four testnet deployments with `canonical: false`. The salts are `keccak256("glaux/deploy/v1/" || role)`. The supporting `F` and `V` addresses carry forward from the historical DAG. The other four nodes have new addresses. `Glaux7579Adapter` and `FalconSessionValidator` are optional modules outside the six-node core DAG (see the [v0.8.0 module sizes](#v080-module-sizes) and the `v0.11.0` 39-test strict Osaka size suite in [`test/size/GlauxSize.t.sol`](../test/size/GlauxSize.t.sol), which covers 25 non-core `codehash.lock` entries, including `Glaux7851ShellCode` and `GlauxL1Header`). `CompactModule v2` is available as an archived read-only benchmark reference in [`glaux-eth/pq-compact-module`](https://github.com/glaux-eth/pq-compact-module).

| Role | Contract | Candidate address |
|---|---|---|
| `F` | `P256Verifier` | `0xA8Aa7d6525aB427D1A4a51cE2a4b2ad7D97d6EF3` |
| `V` | `GlauxSlhVerifier` | `0x8E54Ce06A80620061bf0c54251F5F888b800CAf9` |
| `C` | `GlauxChecks` | `0xD09dfd9DAEF8A1c6b89b54c759351913917D3a2d` |
| `R` | `GlauxCold` | `0x3b7A0Ba150d21F5081Ad382E325D26a9536882da` |
| `I` | `GlauxAccount` | `0x91cc8B13A3860F6b35DDb2E6860825E833b0dC06` |
| `Entry` | `GlauxEntry` | `0x1338667649bBfb818ee6d9F938CF34C3f722b79f` |

`initHash(I) = 0xbd6395082d01ccc117201e039861fec195ca8abc740682d61df84285839a6ce6`.

Constructor pins for the materialized candidate runtime are `CHECKS_HASH = 0xb08ebf8c79fb1ce79dd4013face5b96bc148674ab6a6b3a09df7d916bb5ec351`, `COLD_HASH = 0x52d43c7c23cb019b86bef9188ba50fcb8cdc098f630e9a5214e6647b273a4cba`, `P256_SOFT_HASH = 0x861fcab33b8882c3e9d109fdeaf29d2c8b62a06079561b1c0b106c1ce04575f4`, `SLH_VERIFIER_HASH = 0xe12f569992d5fe0c2c122e12f661ee1af45c14df882f3c4f37258f42b4207039`.

### Candidate contract sizes

The v0.6.0 runtime and unlinked initcode below are measured from pinned compiler output (`solc 0.8.28+commit.7893614a`, `optimizer_runs = 10000`, `via_ir = false`, `bytecode_hash = "none"`, identical under Prague and Osaka; `P256Verifier` with `solc 0.8.21`, `via_ir = true`). The [candidate manifest](../deploy/glaux-k1-testnet-candidate.json) records deployment inputs and hashes after constructor arguments and immutables are materialized.

| Contract | Runtime | Margin below EIP-170 (24,576 B) | Initcode before arguments | Margin below EIP-3860 (49,152 B), including arguments |
|---|---:|---:|---:|---:|
| `GlauxAccount` | 22,956 B | 1,620 B | 23,552 B | 25,504 B |
| `GlauxChecks` | 21,687 B | 2,889 B | 21,994 B | 27,094 B |
| `GlauxCold` | 20,794 B | 3,782 B | 21,128 B | 27,960 B |
| `GlauxEntry` | 6,250 B | 18,326 B | 6,595 B | 42,525 B |
| `GlauxSlhVerifier` | 2,058 B | 22,518 B | 2,086 B | 47,066 B |
| `P256Verifier` | 3,470 B | 21,106 B | 3,497 B | 45,655 B |

## v0.5.0 pre-canonical candidate

The v0.5.0 deployment manifest recorded the six-node NICK CREATE2 DAG with `canonical: false` and no chain deployment entries. The salts are `keccak256("glaux/deploy/v1/" || role)`. The supporting `F` and `V` addresses carry forward from the historical DAG. The other four nodes have new addresses.

| Role | Contract | Candidate address |
|---|---|---|
| `F` | `P256Verifier` | `0xA8Aa7d6525aB427D1A4a51cE2a4b2ad7D97d6EF3` |
| `V` | `GlauxSlhVerifier` | `0x8E54Ce06A80620061bf0c54251F5F888b800CAf9` |
| `C` | `GlauxChecks` | `0x7eeb55A568A267465A1744B24c2B7C78c388bE7C` |
| `R` | `GlauxCold` | `0xF787C1aA21a75352B7F72Dba97bDbD3811db4a80` |
| `I` | `GlauxAccount` | `0x00f477C6169B84121A27A1E79c17Ba127f370576` |
| `Entry` | `GlauxEntry` | `0xf383e8D0C2ECEF63454F75f27b69086c3fC8DE0B` |

`initHash(I) = 0xe7aa4c93f7865c4eabfa5d1c7c58b2daea3024f58bb060142f3e83c6b274bd7a`.

Constructor pins for the materialized candidate runtime are `CHECKS_HASH = 0x67fcb4dcdadac063835a74bc844ccae382dcc45c937a212eb34b4e02d6f2cce2`, `COLD_HASH = 0x091784fbcb8b821c9caef395cc47eee0a963516eee4cba6379a9ed6b4aaa1f00`, `P256_SOFT_HASH = 0x861fcab33b8882c3e9d109fdeaf29d2c8b62a06079561b1c0b106c1ce04575f4`, `SLH_VERIFIER_HASH = 0xe12f569992d5fe0c2c122e12f661ee1af45c14df882f3c4f37258f42b4207039`.

### Historical v0.5.0 candidate contract sizes

The v0.5.0 runtime and unlinked initcode below were measured from pinned compiler output. Its candidate manifest recorded deployment inputs and hashes after constructor arguments and immutables were materialized.

| Contract | Runtime | Margin below EIP-170 (24,576 B) | Initcode before arguments | Margin below EIP-3860 (49,152 B), including arguments |
|---|---:|---:|---:|---:|
| `GlauxAccount` | 22,464 B | 2,112 B | 23,060 B | 25,996 B |
| `GlauxChecks` | 20,378 B | 4,198 B | 20,685 B | 28,403 B |
| `GlauxCold` | 17,796 B | 6,780 B | 18,130 B | 30,958 B |
| `GlauxEntry` | 5,428 B | 19,148 B | 5,773 B | 43,347 B |
| `GlauxSlhVerifier` | 2,058 B | 22,518 B | 2,086 B | 47,066 B |
| `P256Verifier` | 3,470 B | 21,106 B | 3,497 B | 45,655 B |

## Release `v0.4.0` local measurements

Provenance for every figure in this section: Foundry `1.7.1`; `solc 0.8.28+commit.7893614a` with the legacy pipeline (`via_ir = false`) for account contracts and `solc 0.8.21` for `P256Verifier`; `foundry.toml` (Prague) and `foundry.osaka.toml` (Osaka), with `isolate = true` in the Osaka profile; `src/` bytecode as locked in the `v0.4.0` revision of `codehash.lock` (`canonical: false`). These are local test-bench results on the `v0.4.0` tree with constructor pins bound to the historical v0.4.0 DAG (`canonical: false`), not results from a canonical deployment or a public network. Compared to `v0.3.0`, `GlauxAccount` increases by `510 B` to `20,876 B` runtime (`21,458 B` unlinked initcode), `GlauxEntry` unlinked initcode increases by `63 B` to `5,773 B` (`5,428 B` runtime unchanged), and `GlauxChecks` initcode is `18,428 B` (`+25 B` vs the `v0.3.0` tag to embed `SLH_VERIFIER_HASH`; runtime `18,121 B` unchanged) (see [contract sizes](#historical-v040-contract-sizes)). Items that need physical devices, external RPC history, or external forks stay `pending` until measured; no figure below is extrapolated.

| Item | Live result at `v0.4.0` | Status |
|---|---|---|
| SLH-DSA ACVP vectors, post-quantum acceptance suites, and `ReplayInitReserveSlhNegatives` | All active suites pass | Passed (local) |
| Signing on physical devices (Ledger, platform and roaming passkeys) | Not measured | `pending` (hardware required) |
| `0x100` P-256 precompile probe (`Precompile100Probe.t.sol`), including the negative `PV_H ^ 1` probe | `5/5` pass on Prague (`native=0`, software `P256Verifier` pinned by `P256_SOFT_HASH`) and `5/5` pass on Osaka (`native=1`) | Passed (local) |
| Signed-call gas overhead (`SignedCallGas.t.sol`, `CALL_OVERHEAD = 39_456`) | `4/4` pass on Prague and on Osaka (`isolate = true`) | Passed (local) |
| Post-MIGRA ERC-4337/ERC-1271 forwarding (`ModePqForward4337And1271`), `GlauxErc6492E2E`, `BundlerValidationMatrix`, `Safe2of3Comparator`, `PreAuditSecurityAssurance`, `MemoryLinearityGate`, `SrcBranchCoverage`; `scripts/recovery/tests`, `scripts/bundler/tests`, `scripts/testnet/tests` | All listed suites pass (`3,529/3,529` Prague default + `2/2` `-vvv` return-guard; `3,454/3,454` Osaka default + `2/2` `-vvv` return-guard; recovery tooling unit tests and `1/1` live two-chain Anvil E2E pass); `100%` (`307/307`) LCOV Solidity branch coverage (outside inline `assembly` blocks) across all `11` executable `src/` files on Prague (`3,472/3,472` coverage tests) | Passed (local) |
| Historical mainnet probes through pruned public RPC endpoints | Not measured | `pending` (external RPC required) |
| Safe comparator cells on an external fork | Not measured | `pending` (external fork required) |
| Contract sizes against EIP-170 and EIP-3860 | Identical on Prague and Osaka (`profile_bytecode_identity.py`: `OK 11 contracts`); strict Osaka `GlauxSize.t.sol` `18/18` pass without `--code-size-limit` (table below) | Passed (local) |
| Full `45`-cell `(k, q)` EIP-7825 gas-cap grid, `SEL_PQ_CERT`, `INIT_RESERVE`, and worst-case WebAuthn creation (`test/migra/MigraCapGrid2p24.t.sol`, Osaka) | `9/9` pass; every cell with `2 + 2k + q <= 16` SLH-DSA verifications fits a `2^24` gas limit and every cell with `>= 17` fails under it ([Specification §4.3](spec/spec-part-01.md#43-continuous-integration-measurements)) | Passed (local) |

### Historical v0.4.0 contract sizes

| Contract | Runtime | Margin below EIP-170 (`24,576 B`) | Initcode before constructor arguments | Candidate margin below EIP-3860 (`49,152 B`, arguments included) |
|---|---:|---:|---:|---:|
| `GlauxAccount` | `20,876 B` | `3,700 B` | `21,458 B` | `27,598 B` |
| `GlauxChecks` | `18,121 B` | `6,455 B` | `18,428 B` | `30,660 B` |
| `GlauxCold` | `15,276 B` | `9,300 B` | `15,596 B` | `33,492 B` |
| `GlauxEntry` | `5,428 B` | `19,148 B` | `5,773 B` | `43,347 B` |
| `GlauxSlhVerifier` | `2,058 B` | `22,518 B` | `2,086 B` | `47,066 B` |
| `P256Verifier` | `3,470 B` | `21,106 B` | `3,497 B` | `45,655 B` |

`GlauxAccount` runtime is also `1,652 B` below `22,528 B` (EIP-170 minus `2,048 B`). Compared to `v0.3.0`, `GlauxAccount` runtime grows by `510 B` (`20,366 B` -> `20,876 B`; unlinked initcode `20,948 B` -> `21,458 B`) and `GlauxEntry` unlinked initcode grows by `63 B` (`5,710 B` -> `5,773 B`; runtime `5,428 B` unchanged), while `GlauxChecks` initcode is `18,428 B` (`+25 B` vs the `v0.3.0` tag `18,403 B` to embed the `SLH_VERIFIER_HASH` constructor pin; runtime `18,121 B` unchanged).

### Public testnet-candidate deployment (`canonical: false`)

On 2026-12-08 an **earlier pre-`v0.4.0` testnet-candidate** six-node DAG (`F..E`, with `I = 0x1A999bA7D65EB904F8ff6769dBaB16c02Bcb27b7` and `E = 0x8075ec877039BA54ae3931C98c6f2014E0E18edE`) was broadcast deterministically through `NICK` on three public testnets and verified on-chain. Its `F`, `V`, `C`, and `R` nodes were reused in the 2026-12-10 v0.4.0 broadcast. Only `I` and `E` changed between these two historical DAGs. The earlier `GlauxAccount` predates the `v0.4.0` changes (`20,366 B` runtime). It is not the `v0.3.0` tag build either: its `GlauxChecks` at `C` already embeds `SLH_VERIFIER_HASH` (`18,428 B` initcode, against `18,403 B` at the `v0.3.0` tag). The two candidates compare as follows:

| | Earlier pre-`v0.4.0` DAG (`2026-12-08`) | `v0.4.0` candidate (`2026-12-10`) |
|---|---|---|
| `F`, `V`, `C`, `R` | addresses listed in the earlier candidate measurements below | reused from 2026-12-08 |
| `I` (`GlauxAccount`) | `0x1A999bA7D65EB904F8ff6769dBaB16c02Bcb27b7` (`20,366 B`) | `0x196FEA1AB1653a28e51f38Ce4cC0d2EAbC3b9689` (`20,876 B`) |
| `E` (`GlauxEntry`) | `0x8075ec877039BA54ae3931C98c6f2014E0E18edE` | `0x54FF4E4c6AB4556A9dC7525948299c2E2BaD40f6` |
| `GlauxAccount.initHash()` | `0x8447dabf3bee9808548b9786b3c393767b54c849979d11fe8a23300f36d0efe9` | `0xe69d9c52a1a0b2399091e19a04441cd563c78e1dba278dd28cebdb5b5e428952` |
| Broadcast | Arbitrum Sepolia, Base Sepolia, Ethereum Sepolia | Arbitrum Sepolia, Base Sepolia, and Ethereum Sepolia |

#### Historical v0.4.0 receipts and checks (2026-12-10)

These six transactions completed the historical `v0.4.0` DAG on the three testnets. Each network reused its `F`, `V`, `C`, and `R` deployments from 2026-12-08. [Historical deployment manifest](https://github.com/glaux-eth/glaux/blob/26d5b8b648aba408abf217801b43ede6fba4c584/deploy/glaux-k1-testnet-candidate.json)

| Network (chain ID) | Role | Block | Gas used | Transaction hash |
|---|---|---:|---:|---|
| Arbitrum Sepolia (`421614`) | `I` | `336555367` | 4,559,121 | `0xc56acd4610aae4eb359e1e6e3a3c1727fc29d4459e01b1fa75cdedfb117bab30` |
| Arbitrum Sepolia (`421614`) | `Entry` | `336555380` | 1,230,381 | `0xa30ab8c4693096c6bae77a771f67b208029d852f4c526f72eb3fb31decdb1f33` |
| Base Sepolia (`84532`) | `I` | `69874641` | 4,559,121 | `0x4f17e629614afbf1f26a862e64ad74ddf025e5a63a5c1533cdb2ddcd85706a2a` |
| Base Sepolia (`84532`) | `Entry` | `69874649` | 1,230,381 | `0x520131b743aa9679e79450d5f146fd5e9c478c69e55945303c7f0b73bbfe5e9c` |
| Ethereum Sepolia (`11155111`) | `I` | `12308255` | 32,486,919 | `0xd0e1b31c3766e0421f096f279607ee30e330d1e1da663d69a4d32d21c4433e03` |
| Ethereum Sepolia (`11155111`) | `Entry` | `12308277` | 8,608,641 | `0x6a0937dcc518d0e45350e45b41835cd207b0eb7dbe35d128e19f811b0ade7d04` |

On 2026-12-10, the manifest check reported `6/6` DAG nodes `deployed` on each network. Each live `GlauxAccount.initHash()` matched `0xe69d9c52a1a0b2399091e19a04441cd563c78e1dba278dd28cebdb5b5e428952`. Both `call_overhead` and `p256_precompile` passed on all three networks.

The live verification used `scripts.testnet.qualify_network --manifest` with the historical deployment manifest. The manifest in this checkout describes the newer [live Tier 1 testnet deployments](multichain.md#live-tier-1-testnets-v060-pre-canonical-candidate-canonical-false).

With live RPCs, the [SDK multi-testnet demo](../sdk/examples/multi-testnet-demo.ts) matched `18/18` runtime code hashes. Its read-only ERC-6492 counterfactual signature probe returned `valid` on `3/3` networks using the deployed `GlauxEntry` address, live chain data, and local signature verification. The SDK adapter reported `supported` for EIP-5792 `wallet_getCapabilities` on `3/3` networks.

The historical deployments are for testing only, and no network is declared qualified. Per-network qualification, live ERC-4337 bundler acceptance, real-device tests, and an external security audit remain open.

#### Earlier candidate measurements (2026-12-08)

The following costs and probes apply to the earlier six-node DAG.

- **Arbitrum Sepolia (`421614`):** blocks `336075610..336075669`; `14,302,904` gas total across `F..E` (`GlauxAccount` `4,449,459` gas); `0.000286 ETH` total cost.
- **Base Sepolia (`84532`):** blocks `69138390..69138427`; `14,302,904` gas total across `F..E` (`GlauxAccount` `4,449,459` gas); `0.000086 ETH` total cost.
- **Ethereum Sepolia (`11155111`):** blocks `12296720..12296725`; `101,339,730` gas total across `F..E` (`GlauxAccount` `31,698,861` gas and `GlauxChecks` `28,238,190` gas under the live Sepolia code-deposit gas repricing); `0.000038 ETH` total cost.

On all three networks for that earlier pre-`v0.4.0` DAG, the six deployed addresses (`F` `0xA8Aa7d6525aB427D1A4a51cE2a4b2ad7D97d6EF3`, `V` `0x8E54Ce06A80620061bf0c54251F5F888b800CAf9`, `C` `0xe57C6AD3eAac7bf64b8D423aE6B80accD467D8C4`, `R` `0xa334c6ca01C9747e2c831fc7eB2fEEB47dF23997`, `I` `0x1A999bA7D65EB904F8ff6769dBaB16c02Bcb27b7`, `E` `0x8075ec877039BA54ae3931C98c6f2014E0E18edE`), the six runtime byte lengths (`F` `3,470 B`, `V` `2,058 B`, `C` `18,121 B`, `R` `15,276 B`, `I` `20,366 B`, `E` `5,428 B`), the six `runtime_codehash` values, and `GlauxAccount.initHash()` (`0x8447dabf3bee9808548b9786b3c393767b54c849979d11fe8a23300f36d0efe9`) matched byte-for-byte.

Read-only ERC-6492 counterfactual `eth_call` probes against the earlier pre-`v0.4.0` DAG's `GlauxEntry` (`0x8075ec877039BA54ae3931C98c6f2014E0E18edE`) and `GlauxAccount` (`0x1A999bA7D65EB904F8ff6769dBaB16c02Bcb27b7`) on all three networks (`Arbitrum Sepolia` head `336079979`, `Base Sepolia` head `69144394`, `Ethereum Sepolia` head `12296803`) passed 12/12 across all four classical key types (`P256_RAW`, `P256_WEBAUTHN`, `SECP256K1_RAW`, `SECP256K1_EIP712`: valid signature `0x01`, 1-bit-flipped digest `0x00`, and post-probe `eth_getCode == 0x`); external third-party public-network ERC-6492 verifiers remain unverified.

## Current CI scope and exclusions

The current [CI workflow](../.github/workflows/ci.yml) verifies reproducible `src/` bytecode (`codehash_lock.py`, identical across Prague and Osaka), runs the Python oracle and tool tests across four shards, checks documentation separately, and runs the offline Foundry test suite with explicit exclusions documented in [`test/pq/README.md`](../test/pq/README.md#expected-failures):

- **Branch coverage and parity.** The [`v0.11.0` run](#v0110-module-and-client-evidence) measured Solidity branches outside inline assembly on Prague. The coverage run had zero failures and zero skips. The committed parity manifest lists 64 parity files with 15,057 vectors and 12 machine files, for 76 files total. [Coverage gate](../.github/tools/run_branch_coverage.py)
- **Solidity CI scope and exclusions (`v0.11.0`).** CI runs the offline Solidity suites on Prague and Osaka, all `15,057` `ParityRead` oracle parity vectors (`64` parity files), strict Osaka EIP-170 and EIP-3860 size checks (`39/39`), and the `100%` LCOV branch coverage gate across `src/`. Applying the CI filters to the 4,805 methods listed by `forge test --list` excludes 541 from the main Prague step. The four groups overlap.

  1. `ParityWrite`, the offline vector writer. CI runs `ParityRead` in full.
  2. Suites requiring the untracked `7,585`-file local PQB corpus. These include the matched `test/pqb-{migra,modlock,pqspend}/*` suites, `PqbPropsTest` (`136` methods and `3,262` mutation cases), `PqbKitParityTest`, `PqbReaderTest` and `test_presentVectorPreservesDirectReadBytes`. Local runs use the generated corpus.
  3. `CorpusReplayTest` (`52` methods) and two `PqaWorldsTest` cases (`test_T9_*`) tracked in the local gas-margin red list.
  4. Of 14 `-vvv` debug-tracer tests, CI runs 3 in dedicated `-vvv` steps on both Prague and Osaka. These are `test_returnGuard_precedesCopyInCore`, `test_returnGuard_traceWitnessOnModel` and `GlauxCoreReplacementV2TraceTest::testValidationOpcodeTrace`. The 11 `ModLockOrderTrace` tests require the local PQB corpus and overlap with the second group.

  Osaka filters `75` more methods (`616` total). The same CI job runs those methods on Prague. They cover six absent-`0x100` trace tests, 36 single-transaction nonce harness tests, and 33 brute-force byte-mutation loops that exceed `2^30` gas under `--isolate`. [Build and test instructions](../BUILDING.md#run-the-tests)
- **Live Anvil recovery and comparative tests:** CI runs `scripts/recovery/tests/test_e2e_anvil.py` (recovery prototype evidence) live in the Solidity job after the full build, with `GLAUX_OUT_DIR=out`. In that run a missing `anvil` binary or missing artifacts fail the test instead of skipping it ([build instructions](../BUILDING.md#run-the-live-anvil-recovery-test)). The same file skips in the Python job, which has neither `anvil` nor compiled artifacts. The live test cases in `scripts/e8/tests/` (comparative fixtures) skip in CI because they also need out-of-tree upstream clones. The offline `scripts/e8/tests/` unit tests run in CI, and the live comparative suite runs locally when `GLAUX_OUT_DIR` and `E8_UPSTREAM_DIR` are provided.
- **Leak scan coverage:** CI scans the tracked tree with `tree_scan.py` and runs `gitleaks` over a `git archive HEAD` export of that tree, in addition to the fixture checks for both scanners; `check_docs_consistency.py` checks that the README status names the latest release and links the security policy and evidence, rejects per-guide status banners, and checks root Markdown files, `docs/` and the SDK README for stale release statements, broken links, anchors and repository paths, unlinked specification references, factual regressions, internal references and first-person plural prose. Named wallet comparisons stay out of the root README and overview.

## Open empirical and architectural questions

Several design questions remain open until measured in the verification matrix or decided prior to canonical deployment:

- **Unknown-address discovery cost.** The indexing decision is settled in `v0.2.0`: `Configured`, `KeyChanged`, and `PqChanged` stay unindexed, and a separate `Discover(bytes32 indexed slotHash)` log lets a client holding one curve key filter `eth_getLogs` by `[DISCOVER_TOPIC, slotHash]` ([Specification §7.10](spec/spec-part-03.md#710-errors-and-events)). Because any contract can emit that topic, every log emitter stays an untrusted candidate until the pinned-block checks of [Specification §7.9](spec/spec-part-03.md#79-recovery) pass. The cost and completeness of that scan on public networks with pruned log history, and when to fall back to the non-secret [recovery descriptor](client-guidance.md#optional-independent-exit-profile-and-recovery-descriptor), remain unmeasured.
- **Sequence v3 equivalence.** The [comparison](comparison.md#common-untouched-network-recovery-scenario) pairs the published Sequence v3 receipts (`274,064` / `277,055` gas) with [isolated `v0.6.0` recovery](e8-comparative-fixtures.md#isolated-chain-b-recovery) (`421,200` / `450,695` gas for three / four keys). Sequence used less gas and calldata but required `307 B` / `349 B` of archived update links in the tested flow. Publishing those links on Chain A would change the archive requirement. glaux relies on public logs and transaction inputs and recovers in one transaction. The cost of the two approaches on public networks remains open.
- **Long-history compaction and archive dependency.** Without a trusted checkpoint, an untouched network copy must replay every historical classical block in `updateNonce` order; local Foundry curves measured on an already-anchored clone ([`replay-cost-curve.md`](replay-cost-curve.md)) show that `k = 100` fits EIP-7825 (`16.77M`) on `0x100` while `k = 255` requires multi-transaction chunking (`4` txs at chunk `64` on `0x100`; `19` txs at chunk `14` on `P256SoftVerifier`). Birth cost on an untouched copy, live rollup L1 data fees, and archive-free public recovery remain open.
- **Consumer hardware for SLH-DSA and correlated reserve placement.** Until consumer hardware wallets hold FIPS 205 SLH-DSA keys, reserve custody on paper or isolated software reintroduces secret backup trade-offs, and placing reserve keys alongside daily phone/cloud credentials correlates their loss ([post-quantum design](post-quantum.md)).
