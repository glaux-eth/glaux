# Evidence and qualification status

This page tracks what is specified, what has been exercised in the local test bench, and which real-world demonstrations and measurements are still required before claiming production readiness.

Release `v0.15.0` (2026-12-30) includes the local, undeployed [k2 core candidate](../deploy/glaux-k2-testnet-candidate.json). The frozen `v0.6.0` k1 core (`d7dfcb46`) went live on [four Tier 1 testnets](multichain.md#live-tier-1-testnets-v060-pre-canonical-candidate-canonical-false) on 2026-12-17. Both baselines are marked `canonical: false`. `@glaux-eth/sdk` `0.15.0` is prepared in this checkout while npm currently serves `0.12.0` (`npm install @glaux-eth/sdk`, `latest` and `alpha` dist-tags; `0.12.0` shipped under `alpha` on 2026-12-21 and was promoted to `latest` on 2026-12-22; publication of `0.15.0` to npm remains pending). Full release qualification remains open. [Operator acceptance and publication items](milestones.md#testnet-qualification-checklist)

The [Issue #47 probes](pq-aa-matrix.md) on 2026-12-21 found ERC-4337 birth estimates below 500,000 gas on Base, Arbitrum and OP Sepolia. On [Ethereum Sepolia](proofs/issue-47/live-v060-11155111.json), Pimlico estimated `714,172` gas for raw P-256 and Candide returned `AA13`. Deployless ERC-6492 verification passed on all four. Funded submission and inclusion remain untested.

See the [historical deployment record](#public-testnet-candidate-deployment-canonical-false) for the 2026-12-10 broadcasts of `v0.4.0`.

## Evidence levels

| Level | Meaning |
|---|---|
| **Specified** | Defined in the normative [Specification](spec/README.md), which covers the protocol for the local `v0.15.0` (`k2`) candidate. |
| **Exercised in local test bench** | Foundry and Python checks cover the local `v0.15.0` (`k2`) candidate, subject to documented CI exclusions. The [k2 manifest](../deploy/glaux-k2-testnet-candidate.json) records deterministic NICK CREATE2 addresses and constructor pins, and [`codehash.lock`](../codehash.lock) records the build pins (`canonical: false`). The [k1 manifest](../deploy/glaux-k1-testnet-candidate.json) records the live `v0.6.0` testnet deployments. |
| **Reproduced independently** | Demonstrated end to end from a clean environment by a separately implemented client or external comparison fixture with pinned commit and inputs. |
| **Qualified on real devices/networks** | Measured and verified on real commercial signing hardware, public networks, and bundlers under the release qualification criteria ([Specification §4.4](spec/spec-part-01.md#44-network-and-release-qualification), [§9](spec/spec-part-03.md#9-device-compatibility)). |

## Verification matrix

Every acceptance item below states a core protocol or ownership claim, the test required to prove it, and its recorded qualification status. Failed or partial configurations are recorded openly alongside passing ones.

| Claim to establish | Required test protocol and preconditions | Recorded qualification status |
|---|---|---|
| Daily mobile convenience and real prompts | Enroll a device-bound P-256 key and a synchronized passkey; record actual OS prompts, confirmation counts, supported OS versions, and observed failure modes. | Open. The [Safari reports](device-testing.md#safari-reports-from-2026-12-29) verify WebAuthn assertions but record no prompt counts and do not establish device binding. |
| Reversible dependency (`A+B` to `C+D` exit) | Create a 4-key account, spend with `A+B`, lose access to `A`, `B`, and the original app, recover with `C+D` in a separately written client, execute two sequential `REPLACE` transitions, and spend from the same address. | Independent local CLI prototype (`scripts/recovery/`, zero oracle imports) with EntryPoint v0.7 unwrapping and offline signature verification exercised on two local Anvil instances (`v0.3.0`: `73/73` unit tests and `1/1` live two-chain Anvil E2E pass); a software-signer exit across Ethereum Sepolia and Arbitrum Sepolia is published in [docs/proofs/issue-46/](proofs/issue-46/README.md) ([Issue #46](https://github.com/glaux-eth/glaux/issues/46)); real-device exit and additional networks remain pending ([Issue #26](https://github.com/glaux-eth/glaux/issues/26)) |
| Future-network continuity | Retire initial keys after two valid rotations; initialize and operate an untouched eligible network (including receive-only deposits) using `BirthSegment` and signed history without retired private keys. | Local two-chain Anvil E2E test (including pre-creation receive-only deposit via `scripts/recovery/`) passes, and a software-signer demonstration across Ethereum Sepolia and virgin Arbitrum Sepolia is published in [docs/proofs/issue-46/](proofs/issue-46/README.md) ([Issue #46](https://github.com/glaux-eth/glaux/issues/46)); broader multi-testnet cost measurements and physical-device runs remain pending ([Issue #3](https://github.com/glaux-eth/glaux/issues/3), [Issue #26](https://github.com/glaux-eth/glaux/issues/26)) |
| Recovery without app backup (known vs unknown address) | For known-address recovery, delete app-local storage and keep the [recovery descriptor](client-guidance.md#optional-independent-exit-profile-and-recovery-descriptor) and chain data. For unknown-address discovery, also withhold the descriptor, address and creation data, then measure the full-chain log scan and validate candidate clones. | Event-indexing decision closed in `v0.2.0`: a hybrid account emits indexed `Discover(slotHash)` once per birth seat and once per `REPLACE`/`ADD` installation; a native `n = 0` account emits none and is recovered only from its address, `BirthSegment`, or descriptor ([Specification §7.10](spec/spec-part-03.md#710-errors-and-events)). The local CLI prototype (`glaux.recovery-descriptor.v1`, descriptor recovery through an RPC proxy that simulates pruned `eth_getLogs`, and curve-key discovery by `[DISCOVER_TOPIC, slotHash]`) enforces the authenticated client procedure of [Specification §7.9](spec/spec-part-03.md#79-recovery): exact clone runtime, `ANCHORED` set and both `MODE_PQ` and `UPGRADED` clear, and a configuration rebuilt from signed birth and update calldata (offline signature verification) holding the queried key in a current seat, all read at one pinned block. The live two-chain Anvil E2E (`1/1` pass) includes a contract that emits forged `Discover` logs and is rejected. Live public-network scan measurements and pruned-RPC historical mainnet probes remain pending ([Issue #5](https://github.com/glaux-eth/glaux/issues/5)) |
| Credential and RP ID portability | Test platform passkeys and roaming FIDO2 keys (via CTAP with the original RP ID) after removing the original app and domain; publish passing and failing authenticator profiles separately. | Open (unverified on real authenticators; [Issue #5](https://github.com/glaux-eth/glaux/issues/5)) |
| Immediate vs deferred delivery | Test immediate delivery and delayed catch-up of classical blocks (`config`, `updateAndSpend`) and reserve certificates (`pqCert`, or leading `MIGRA` certificates) across multiple networks, including interrupted delivery and resume; verify exact per-network cutoff of old keys. | Contract behavior tested locally; ordered classical catch-up across Ethereum Sepolia and Arbitrum Sepolia with software signers is published in [docs/proofs/issue-46/](proofs/issue-46/README.md) ([Issue #46](https://github.com/glaux-eth/glaux/issues/46)); reserve certificate catch-up, interrupted-resume drills, and broader multi-testnet cost measurements remain pending ([Issue #3](https://github.com/glaux-eth/glaux/issues/3), [Issue #7](https://github.com/glaux-eth/glaux/issues/7)) |
| Submitter and RPC independence | Execute native and recovery transactions through alternative RPC endpoints and submitters (no project backend), including native batch gas reimbursement and token-only recovery funding. | Contract path tested locally; live endpoint tests pending ([Issue #4](https://github.com/glaux-eth/glaux/issues/4)) |
| Honest comparative fixtures | Compare three-key sequential retirement and four-key simultaneous loss across glaux, Sequence v3, Safe and Coinbase Smart Wallet. | [Isolated `v0.6.0` recovery](e8-comparative-fixtures.md#isolated-chain-b-recovery) covers both Chain B transactions on Prague and Osaka. The [historical two-chain run](e8-comparative-fixtures.md#measurement-setup-and-accounting-boundary) covers Chain A reconstruction and the pinned peers. Full two-chain reruns, public testnet costs, rollup fees, passkey comparators and external Safe fork tests remain open. |
| Long-history replay cost curve | Measure calldata size, gas, rollup L1 data fees, and transaction splitting for `1`, `10`, `50`, `100`, and `255` rotations on an untouched copy (both with `0x100` and `P256SoftVerifier`), plus recovery without archive nodes. | Local Foundry calldata, execution-gas, EIP-7623 floor, and multi-tx split curves (`k` = `1`–`255`) measured on Prague (`P256SoftVerifier`) and Osaka (`0x100`) on an already-anchored clone in [`replay-cost-curve.md`](replay-cost-curve.md); birth cost on an untouched copy (`BirthSegment`), live rollup L1 data fees, and public-network archive-free recovery remain open ([Issue #8](https://github.com/glaux-eth/glaux/issues/8)) |
| Per-network `MIGRA` and post-quantum continuity | On a reserve with two or more tested SLH-DSA signers, deliver `MIGRA` on one copy while leaving another classical, verify classical rejection (`ecrecover`/`0x100`/ERC-4337/ERC-1271) on the migrated copy, and execute `pqSpend`. | Tested in local test bench; real signer and multi-testnet qualification pending ([Issue #7](https://github.com/glaux-eth/glaux/issues/7)) |
| External assurance and pre-mainnet gates | Resolve excluded mutation coverage (`136` `PqbProps` / `3,262` cases), correlated-key quorum assurance, red-team review, independent external security audit, and the post-audit canonical ceremony (canonical salts, literals, and addresses). | Partially closed; external audit open. All `136` `PqbProps` (`3,262` mutation cases) pass locally once the untracked PQB corpus is generated, while CI still excludes `PqbPropsTest` ([CI scope](#current-ci-scope-and-exclusions)). Pre-audit correlated-key quorum analysis, the `Spec §10.4` `r`-value red-team re-examination (`kept not adopted`), the 10-pair classical matrix, and the stateful honest-oracle invariant suite are published in [`quorum-and-r-value-analysis.md`](quorum-and-r-value-analysis.md) and [`QuorumIndependenceMatrix.t.sol`](../test/assurance/QuorumIndependenceMatrix.t.sol). The independent external security audit and the post-audit canonical ceremony remain open ([Issue #6](https://github.com/glaux-eth/glaux/issues/6)) |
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

The historical run record (`67d862ae`) describes the `119`-target snapshot and reports results for the `29` core and `7` `GlauxCoreReplacementV2` upgrade targets only. Local Foundry runs killed 29/29 core targets and 7/7 upgrade targets, with zero survivors and zero invalid mutants. Those two groups are identical in the later `124`-target snapshot after `v0.11.0` (`88` module, `29` core and `7` upgrade). The current catalog has `153` targets (`115` module, `31` core and `7` upgrade). The run results above do not cover the module targets or the current catalog as a whole.

## Experimental capability fragments

The [account](../src/modules/GlauxCapabilityFragmentAccount.sol) gives one signer a transfer allowance per class. It counts the previous and current windows together. Two of three guardians can rotate or revoke the signer without resetting the budget. The asset, recipients, limits and guardians are fixed at deployment. Unsupported assets cannot be recovered. Use only on a local test bench, never with real funds.

The [official EntryPoint v0.7.0 tests](../test/modules/GlauxCapabilityFragmentAccount.t.sol) measure 3,268 bytes of `handleOps` calldata for one fast ERC-20 transfer and 7,844 bytes for fallback, with one recipient and an empty proof. The transaction envelope is excluded. Run the suite with `-vvv` for the validation opcode traces. These local runs do not establish public bundler acceptance.

The [SDK](../sdk/src/capabilityFragments.ts) frames signatures. The signer must durably reserve each fast leaf before signing and fence other writers after restore. A trusted restart resumes at the next unused leaf. The on-chain bitmap cannot prevent two signatures from being released for the same leaf.

## Experimental Poseidon2 verifier

The [on-chain verifier](../src/modules/Poseidon2DeepFriBatchVerifier.sol) accounts for one of the 50 noncanonical [`codehash.lock`](../codehash.lock) entries. The
[vector tests](../test/modules/Poseidon2DeepFriBatchVerifier.t.sol) check two
headers against one target. The [EntryPoint integration](../test/modules/Poseidon2DeepFriIntegration.t.sol)
checks direct verifier rejection and uses a test-only bridge for two successful operations per batch.
See [local size and gas measurements](poseidon2-deep-fri.md#local-measurements).
The verifier added four cases to the [mutation catalog](../scripts/tools/run_mutation_campaign.py),
which remove the OOD, grinding, DEEP fold and Merkle root checks individually.

This non-zero-knowledge preimage proof can expose the witness. It does not
verify SLH-DSA signatures. Never use it alone for authorization.

A separate transparent STARK prover and Solidity verifier now run end to end in
[`glaux-eth/pq-stark-prover`](https://github.com/glaux-eth/pq-stark-prover) ([`v2.0.0`](https://github.com/glaux-eth/pq-stark-prover/releases/tag/v2.0.0), five active schemes after retiring `Calendar-SHRINCS`, standalone `no_std` EIP-8288 draft adapter, 23-row offline benchmark, and parallelized prover speedups).
The [Mainnet demo](post-quantum.md#transparent-stark-prover-and-verifier) verified a batch of 128 signatures. The separate [blinded quorum benchmark](post-quantum.md#blinded-quorum-benchmark) recorded in `pq-stark-prover v0.5.1` reports a gas break-even of `t* = 5` signers at the capacity-16 fixture size. With all calldata priced as nonzero and no refund, the modeled transaction costs `4,915,856` gas (`29.3%` of the EIP-7825 cap). Release `v0.7.0` keeps `ZeroDkgQuorumController` on the cubic `v0.5.1` program ID and adds the production-key `Fp4Compact128` verifier (`14,138,612` direct verification gas, `16,165,848` EIP-7623 transaction gas, execute wire `<= 128,225 B`; Safe 1.5.0 `execTransaction` exceeds Osaka's cap at `16.84M`–`16.87M` gas) and the two-contract single-statement L2 verifier (`5,600,830`–`5,622,626` verification gas, `8,351,185`–`8,380,454` direct EIP-7623 transaction gas across C16–C128; wire exceeds Geth's 128 KiB pool limit). Release `v0.8.0` adds the Single-Statement L2 ERC-8569 adapter (`8.45M`–`8.48M` EIP-7623 tx gas) and Safe 1.5.0 signer (`9.38M`–`9.42M` EIP-7623 tx gas), streaming Merkle commitments in `quorum-zk`, and the Merge Tree L2 Solidity verifier (`12.01M` direct EIP-7623 tx gas; `734 gas/record` estimated at `C16384`). Release `v0.9.0` completes in-tree L0 STARK AIR and STARK L2 Solidity verifier coverage for six schemes. The five new C16 STARK L2 fixtures (`leanSPHINCS-160`, `Falcon-512`, `ML-DSA-65`, experimental `Calendar-SHRINCS`, and stateful `leanXMSS`) each report transaction gas below Osaka's `16.78M` cap and proof sizes above Geth's default `128 KiB` transaction-pool limit. The release also adds four direct Solidity verifier suites and ERC-8569 adapters (`DirectFalcon512`, `DirectCalendarShrincs`, `DirectMlDsa65`, `DirectLeanXmss`), hardens `MergeTreeL2Verifier`, and ships six-scheme comparison and testnet matrix tooling. Release `v1.0.0` adds `Fp4Compact128 V2` (`C64` and `C128`). Release `v1.1.0` adds `Coset4Norm.yul` and specializes `QuorumFp4WindowEval`. Release `v1.2.0` rewrites that evaluator (`22,464 B`, `2,112 B` of EIP-170 headroom) and reports cold `--isolate` `verifyQuorumProof` execution gas of `13,561,234` on the standalone `Fp4` `C16` test-domain fixture and `13,891,273` (`C64`) / `14,046,409` (`C128`) on `Fp4Compact128 V2`. [`Fp4` route gas and limits](post-quantum.md#blinded-quorum-benchmark)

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

## v0.15.0 pre-canonical candidate (k2, local / unbroadcast)

The [k2 manifest](../deploy/glaux-k2-testnet-candidate.json) records the six deterministic NICK CREATE2 addresses with `canonical: false`. The candidate is unbroadcast, with zero deployed chains. Relative to k1, `GlauxCold`, `GlauxAccount`, and `GlauxEntry` have rotated addresses.

| Role | Contract | Candidate address |
|---|---|---|
| `F` | `P256SoftVerifier` (`P256Verifier` artifact) | `0xA8Aa7d6525aB427D1A4a51cE2a4b2ad7D97d6EF3` |
| `V` | `GlauxSlhVerifier` | `0x8E54Ce06A80620061bf0c54251F5F888b800CAf9` |
| `C` | `GlauxChecks` | `0xD09dfd9DAEF8A1c6b89b54c759351913917D3a2d` |
| `R` | `GlauxCold` | `0x751d12235d348543E8e1E565653D6A9Af6487909` |
| `I` | `GlauxAccount` | `0x1F69833dbcf9B90e6aeE54c9a4544b5ec10F5e1d` |
| `Entry` | `GlauxEntry` | `0x67c2fEEBa3FcB8754A837dD12aDd4F33497c886D` |

`initHash(I) = 0x1b1a2c612736cd0aaa9f16fbbb59d260018880488e56fef9255f62c22625973d`.

The local build artifacts match the runtime and initcode hashes in [`codehash.lock`](../codehash.lock). The candidate manifest includes constructor arguments in its deployment initcode.

| Contract | Runtime | Initcode before arguments |
|---|---:|---:|
| `GlauxAccount` | 22,948 B | 23,523 B |
| `GlauxCold` | 20,775 B | 21,109 B |
| `GlauxSlhVerifier` | 2,058 B | 2,086 B |

The opt-in `GlauxCoa7579Validator` is outside the core deployment DAG. Its locked artifact measures 13,001 B of runtime and 13,423 B of initcode before arguments.

## v0.6.0 pre-canonical candidate

The deployment manifest records the frozen six-node NICK CREATE2 DAG and its four testnet deployments with `canonical: false`. The salts are `keccak256("glaux/deploy/v1/" || role)`. The supporting `F` and `V` addresses carry forward from the historical DAG. The other four nodes have new addresses. `Glaux7579Adapter` and `FalconSessionValidator` are optional modules outside the six-node core DAG (see the [v0.8.0 module sizes](#v080-module-sizes) and the current 44-test strict Osaka size suite in [`test/size/GlauxSize.t.sol`](../test/size/GlauxSize.t.sol), which covers 32 non-core `codehash.lock` entries, including `Glaux7851ShellCode`, `GlauxL1Header`, `GlauxStagioniEscrow`, `GlauxDefiSessionValidator` and `GlauxCoa7579Validator`). `CompactModule v2` is kept in a retired private benchmark archive (`pq-compact-module`, not publicly hosted).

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
| Signing on physical devices (Ledger, platform and roaming passkeys) | Not measured at `v0.4.0` | Physical qualification remains open before mainnet use. In the [current hardware matrix](device-testing.md#hardware-qualification-matrix), two Safari passkey rows are `founder-verified` for WebAuthn only. The other six rows remain `untested`. |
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
- **Solidity CI scope and exclusions.** CI runs the offline Solidity suites on Prague and Osaka, all `15,057` `ParityRead` oracle parity vectors (`64` parity files), strict Osaka EIP-170 and EIP-3860 size checks (`44/44`), and the `100%` LCOV branch coverage gate across `src/`. At `v0.11.0`, applying the CI filters to the 4,805 methods listed by `forge test --list` excludes 541 from the main Prague step. The four groups overlap.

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

## Historical prototype cost baselines (archived)

These historical prototype measurements, dated 2026-11-04 USD baselines, pre-integration derived design deltas, and `v0.2.0` Osaka `2^24` tables were moved out of normative [Specification §4](spec/spec-part-01.md#4-cost-measurement) to separate historical baselines from normative qualification rules. None of these tables qualifies any release build.

**Historical economic snapshot (2026-11-04 10:17 UTC):** ETH/USD `$2,321.62` (Chainlink block `26340960`); fork blocks: Ethereum `26340955`, Base `53500022`, Arbitrum `521152218`; historical gas prices (2026-10-28 to 2026-11-04): Ethereum p50 `0.079188946 gwei`, p90 `0.648780869 gwei`; Base p50 `0.00605815825 gwei`; Arbitrum p50 `0.020012 gwei`. Arbitrum scenario estimates hold current L1 fees constant at zero; Arbitrum withdrawal remains `pending` gas-only without USD conversion.

**Archived pre-integration size projection:** Earlier analytical projections estimated `GlauxAccount` at `19,499–20,514 B` before per-seat voting and the upgrade channel (`<= 22,474 B` after both, vs `24,740–26,150 B` without `GlauxCold`), `GlauxCold` at `14,528–16,630 B`, and `GlauxChecks` at `16,300–20,600 B` (from an initial `12,601 B` gate build). Actual frozen `v0.6.0` candidate sizes appear under [candidate contract sizes](#candidate-contract-sizes).

### Historical prototype operation costs

The table below reports gas frames (`historical-measurement`) from an earlier prototype that included an inline quantum canary (`B` variants) and an omit-reserve variant without the 32-byte tail (`DC0`). These frames do NOT include `BIRTH`/`BIRTHPQ` creation proofs, `validUntil`, the EIP-191 `0x00` envelope, or the mandatory 32 B configuration tail `X` ([Specification §5.3](spec/spec-part-02.md#53-configuration-commitment)). Signer pair shorthand: `D` = `P256_RAW`, `C` = `SECP256K1_RAW` (3 seats, or `DC4` for 4 seats), `E` = `SECP256K1_EIP712`, `K` = `SECP256K1_RAW`, `W` = `P256_WEBAUTHN`.

| # | Operation | Safe ECDSA | Safe PK WK | Safe PK WW | DC B | DC4 B | DC3 B | DC0 | EE B | KK B | WK B | WW B |
|---:|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| 1 | Creation + first ETH send | 388,549 | 517,086 | 643,138 | 132,743 | 133,521 | 132,743 | 129,233 | 129,519 | 128,277 | 139,870 | 151,483 |
| 2 | ETH send | 65,578 | 84,680 | 101,237 | 64,419 | 65,239 | 64,431 | 63,704 | 61,213 | 59,971 | 71,552 | 83,125 |
| 3 | ERC-20 send | 72,230 | 91,294 | 107,886 | 70,364 | 71,172 | 70,364 | 69,637 | 67,122 | 65,904 | 77,485 | 89,046 |
| 4 | Approve + swap (bundled) | 103,295 | 122,335 | 138,901 | 97,944 | 98,763 | 97,956 | 97,241 | 94,738 | 93,507 | 105,077 | 116,639 |
| 5 | Key change #1 | 87,726 | 104,787 | 230,874 | 59,596 | 60,466 | 59,620 | 58,917 | 57,030 | 55,183 | 66,753 | 89,882 |
| 6 | ETH send after 1 change | 65,602 | 84,671 | 101,237 | 64,230 | 65,025 | 64,230 | 63,515 | 60,987 | 59,757 | 71,350 | 82,923 |
| 7 | ERC-20 send after 1 change | 72,242 | 91,309 | 107,874 | 70,151 | 70,970 | 70,163 | 69,436 | 66,920 | 65,714 | 77,283 | 88,856 |
| 8 | Approve + swap after 1 change | 103,307 | 122,335 | 138,877 | 97,742 | 98,549 | 97,754 | 97,039 | 94,536 | 93,305 | 104,875 | 116,449 |
| 9 | Key change #2 | 87,738 | 104,778 | 230,874 | 59,430 | 60,252 | 59,430 | 58,715 | 56,816 | 54,970 | 66,515 | 89,692 |
| 10 | ETH send after 2 changes | 65,590 | 84,683 | 101,249 | 64,230 | 65,037 | 64,206 | 63,515 | 61,011 | 59,781 | 71,350 | 82,923 |
| 11 | ERC-20 send after 2 changes | 72,242 | 91,321 | 107,886 | 70,151 | 70,970 | 70,163 | 69,448 | 66,932 | 65,714 | 77,283 | 88,856 |
| 12 | Approve + swap after 2 changes | 103,307 | 122,335 | 138,889 | 97,718 | 98,561 | 97,754 | 97,039 | 94,536 | 93,305 | 104,863 | 116,425 |

- **Observed minimum prototype `Safe − glaux` differences (`ETH send`):** `1,159` (`DC B`), `339` (`DC4 B`), `1,147` (`DC3 B`), `1,874` (`DC0`), `4,365` (`EE B`), `5,607` (`KK B`) against Safe ECDSA; `13,128` (`WK B`) and `18,112` (`WW B`) against Safe passkey with matching WebAuthn count (`DC0` is retired). Derived prototype ETH-send L2 ratios vs Safe: `0.873` (Base), `0.882` (Optimism), `0.872` (Arbitrum).
- **Historical deferred-delivery and ERC-4337 prototype frames:** Deferred replay prototype upper bounds: `98,165` gas (`k = 1`) and `128,914` gas (`k = 2`) vs derived Safe sums `153,328` and `241,054` gas. Historical `Safe + Safe4337Module` comparator values: `491,397` / `126,695` / `133,725` / `166,253` gas vs prototype `glaux` `DC`: `221,432` / `112,511` / `118,763` / `145,208` gas (`pending` on final build). Empty-calldata ETH reception: `23,740` gas vs `27,329` gas on Safe.
- **Historical prototype optimisation deltas:** Lightweight `Executed` event (`-680` gas on `DC`; `63,559 → 62,855` on `DC4` with canary); unadopted `via-IR` experiment (`-596` gas on `DC4` ETH send `65,239 → 64,643`; `-629` gas on `DC` `64,419 → 63,790`).
- **Historical prototype `(zero, non-zero)` byte counts (`DC B`):** `(22, 325)`, `(23, 292)`, `(58, 318)`, `(121, 411)`, `(3, 366)`, `(22, 293)`, `(59, 317)`, `(121, 411)`, `(0, 369)`, `(22, 293)`, `(59, 317)`, `(123, 409)`.

### Historical `v0.2.0` Osaka `2^24` grid and creation scenario

**Superseded analytical model:** Before integration, sizing used `G(k, q) = 3,007,773 + 3,150,121k + 1,493,387q − (2 + 2k + q) × 538,307` (`derived` + unknown `U`, placing `(3, 9)` at `16,747,400` gas and `(4, 6)` at `15,955,667` gas).

**Measured `v0.2.0` Osaka grid (`measured`, local test bench):** Foundry `1.7.1`, `solc 0.8.28+commit.7893614a` (`via_ir = false`), `solc 0.8.21` (`P256Verifier`), `foundry.osaka.toml` (`isolate = true`), real `GlauxSlhVerifier`, `src/` commits `fa5b476` / `ef0267e`, `test/migra/MigraCapGrid2p24.t.sol` (`9/9` pass). `WITHIN_95_PCT` means `gasUsed <= 15,938,355` (95% of `2^24`).

| `k` | Max `q` under `2^24` in model | Max `q` within 95% in model | Measured max `q` (`WITHIN_95_PCT`, `capLimit = ok`) |
|---:|---:|---:|---:|
| 0 | 0 | 0 | 0 |
| 1 | 4 | 4 | 4 |
| 2 | 8 | 8 | 8 |
| 3 | 9 | 8 | 8 |
| 4 | 6 | 5 | 6 |

| `MIGRA (k, q)` | Verifications | `gasUsed` | Class | `capLimit` | Notes |
|---|---:|---:|---|---|---|
| `(0, 0)` | 2 | 2,043,765 | `WITHIN_95_PCT` | ok | `execGas` 1,768,025; `zeroFreeBound` 2,044,497 |
| `(1, 0)` | 4 | 3,987,529 | `WITHIN_95_PCT` | ok | |
| `(1, 4)` | 8 | 7,912,940 | `WITHIN_95_PCT` | ok | |
| `(2, 0)` | 6 | 6,029,523 | `WITHIN_95_PCT` | ok | |
| `(2, 8)` | 14 | 13,865,285 | `WITHIN_95_PCT` | ok | |
| `(3, 0)` | 8 | 7,905,764 | `WITHIN_95_PCT` | ok | |
| `(3, 8)` | 16 | 15,836,348 | `WITHIN_95_PCT` | ok | `zeroFreeBound` 15,842,732 |
| `(3, 9)` | 17 | 16,831,512 | `OVER_2P24` | fail | |
| `(3, 12)` | 20 | 19,782,969 | `OVER_2P24` | fail | |
| `(4, 0)` | 10 | 9,961,990 | `WITHIN_95_PCT` | ok | |
| `(4, 6)` | 16 | 15,749,596 | `WITHIN_95_PCT` | ok | `zeroFreeBound` 15,755,536 |
| `(4, 7)` | 17 | 16,637,264 | `OVER_95_PCT` | fail | Fails under `2^24` due to 63/64 forwarding |
| `(4, 8)` | 18 | 17,871,053 | `OVER_2P24` | fail | |
| `(4, 16)` | 26 | 25,699,646 | `OVER_2P24` | fail | |

Standalone `SEL_PQ_CERT` (`q = 4k`, `6k` verifications):

| `k` | Verifications | `gasUsed` (`MODE_PQ = 0`) | `gasUsed` (`MODE_PQ = 1`) | Class | `capLimit` |
|---:|---:|---:|---:|---|---|
| 1 | 6 | 5,901,026 | 5,884,779 | `WITHIN_95_PCT` | ok |
| 2 | 12 | 11,873,244 | 11,843,695 | `WITHIN_95_PCT` | ok |
| 3 | 18 | 17,806,897 | 17,763,139 | `OVER_2P24` | fail |
| 4 | 24 | 23,740,565 | 23,681,798 | `OVER_2P24` | fail |

Conservative `INIT_RESERVE` (`n = 4`, worst-case WebAuthn `adLen = 255`, `cfLen = 1,966`): all `8` transitions `WITHIN_95_PCT`, `capLimit = ok`: `0→1` `1,221,773`; `0→2` `2,227,531`; `0→3` `3,142,030`; `0→4` `4,127,212`; `1→2` `1,197,592`; `1→3` `2,164,154`; `1→4` `3,297,800`; batched `0→1→2` `2,544,644`.

Worst-case WebAuthn creation (`initialize` through `GlauxEntry`, `adLen = 255`, `cfLen = 1,966`, zero-free curve signatures): all `10` `(n, m)` cells `WITHIN_95_PCT`, `capLimit = ok`.

| `n` | `m = 0` | `m = 1` | `m = 2` | `m = 3` | `m = 4` |
|---:|---:|---:|---:|---:|---:|
| 3 | 339,286 | 1,376,406 | 2,303,867 | 3,306,536 | 4,346,280 |
| 4 | 413,306 | 1,459,141 | 2,446,085 | 3,396,118 | 4,357,715 |

**SLH-DSA verification variance (`test/slh/SlhGas.t.sol`):** Across `39` account-shape signatures: `763,405`–`899,985` gas (spread `136,580`). Across `14` NIST ACVP pure-mode signatures: `783,519`–`892,309` gas (spread `108,790`). Asserted thresholds: account shape `807,410`; `fors4095` `831,765`; `fors0` `836,560`; `leaf0` `836,710`; `leaf511` `846,350`. Boundary cells `(3, 8)` and `(4, 6)` sit `95,623` and `182,819` gas below the 95% line by `zeroFreeBound`.

**Derived creation cost scenario (`derived` + unknown `U`, 2026-11-04 prices):** Ethereum Safe baseline `388,549` gas (`$0.071–$0.585`), Base Safe `396,760` gas (`$0.0056–$0.0060`), Arbitrum Safe `396,772` gas (`$0.0184–$0.0186`); EOA first ETH send (`21,000` gas) `$0.0039–$0.0316` (Ethereum), `$0.0003` (Base), `$0.0010` (Arbitrum), excluding L1 data fees, operator fees, and relayer compensation.

| `m` | Gas `Lean128s` (`×Safe` Ethereum) | Ethereum USD | Base USD | Arbitrum USD | Optimism |
|---:|---|---:|---:|---:|---|
| 0 | 183,413 (0.47) | 0.034–0.276 | 0.0026–0.0028 | 0.0085–0.0086 | `pending` |
| 1 | 1,131,824 (2.91) | 0.208–1.705 | 0.0159–0.0170 | 0.0526–0.0530 | `pending` |
| 2 | 2,080,235 (5.35) | 0.382–3.133 | 0.0293–0.0313 | 0.0966–0.0973 | `pending` |
| 3 | 3,028,646 (7.79) | 0.557–4.562 | 0.0426–0.0456 | 0.1407–0.1417 | `pending` |
| 4 | 3,977,057 (10.24) | 0.731–5.990 | 0.0559–0.0599 | 0.1848–0.1861 | `pending` |

### Historical 2026-11-04 EOA and annual baselines

All EOA cells below use `historical-measurement` gas frames and `derived` USD p50 at 2026-11-04 prices (`—` denotes not applicable because an EOA has no in-place rotation or fourth-key activation).

| Network | Operation | Description | EOA gas | EOA USD p50 | Status (gas; USD) |
|---|---|---|---:|---:|---|
| ethereum | `open` | Creation + first ETH | 21,000 | 0.003860779 | `historical-measurement` (creation = 0); `derived` |
| ethereum | `create` | Incremental creation | 0 | 0 | `derived` (no on-chain tx); `$0` |
| ethereum | `eth` | ETH send | 21,000 | 0.003860779 | `historical-measurement`; `derived` |
| ethereum | `erc20` | USDC send | 44,944 | 0.008262803 | `historical-measurement`; `derived` |
| ethereum | `approve` | Approve USDC | 55,558 | 0.010214152 | `historical-measurement`; `derived` |
| ethereum | `swap` | Swap after approve | 118,219 | 0.021734166 | `historical-measurement`; `derived` |
| ethereum | `apswap` | Approve + swap (2 EOA txs) | 173,777 | 0.031948318 | `derived` (sum of 2 txs); `derived` |
| ethereum | `dep_base` | Deposit L1→Base | 620,555 | 0.114086952 | `historical-measurement`; `derived` |
| ethereum | `dep_arb` | Deposit L1→Arbitrum | 91,101 | 0.016748613 | `historical-measurement`; `derived` |
| ethereum | `kc` | Key change | — | — | Not applicable |
| ethereum | `act4` | Fourth key activation | — | — | Not applicable |
| ethereum | `eth1` | ETH after 1 change | 21,000 | 0.003860779 | `historical-measurement`; `derived` |
| ethereum | `erc20_1` | USDC after 1 change | 44,944 | 0.008262803 | `historical-measurement`; `derived` |
| ethereum | `apswap1` | Approve + swap after 1 change | 173,777 | 0.031948318 | `derived` (sum of 2 txs); `derived` |
| ethereum | `kc2` | Second key change | — | — | Not applicable |
| base | `open` | Creation + first ETH | 21,000 | 0.000299372 | `historical-measurement` (creation = 0); `derived` |
| base | `create` | Incremental creation | 0 | 0 | `derived` (no on-chain tx); `$0` |
| base | `eth` | ETH send | 21,000 | 0.000299372 | `historical-measurement`; `derived` |
| base | `erc20` | USDC send | 44,855 | 0.000637850 | `historical-measurement`; `derived` |
| base | `approve` | Approve USDC | 55,437 | 0.000786726 | `historical-measurement`; `derived` |
| base | `swap` | Swap after approve | 116,995 | 0.001652607 | `historical-measurement`; `derived` |
| base | `apswap` | Approve + swap (2 EOA txs) | 172,432 | 0.002439333 | `derived` (sum of 2 txs); `derived` |
| base | `wd_base` | Base→L1 withdrawal initiated | 116,353 | 0.001640455 | `historical-measurement`; `derived` |
| base | `kc` | Key change | — | — | Not applicable |
| base | `act4` | Fourth key activation | — | — | Not applicable |
| base | `eth1` | ETH after 1 change | 21,000 | 0.000299372 | `historical-measurement`; `derived` |
| base | `erc20_1` | USDC after 1 change | 44,855 | 0.000637850 | `historical-measurement`; `derived` |
| base | `apswap1` | Approve + swap after 1 change | 172,432 | 0.002439333 | `derived` (sum of 2 txs); `derived` |
| base | `kc2` | Second key change | — | — | Not applicable |
| arbitrum | `open` | Creation + first ETH | 21,000 | 0.000975665 | `historical-measurement` (creation = 0); `derived` |
| arbitrum | `create` | Incremental creation | 0 | 0 | `derived` (no on-chain tx); `$0` |
| arbitrum | `eth` | ETH send | 21,000 | 0.000975665 | `historical-measurement`; `derived` |
| arbitrum | `erc20` | USDC send | 44,855 | 0.002083975 | `historical-measurement`; `derived` |
| arbitrum | `approve` | Approve USDC | 55,437 | 0.002575617 | `historical-measurement`; `derived` |
| arbitrum | `swap` | Swap after approve | 124,910 | 0.005803351 | `historical-measurement`; `derived` |
| arbitrum | `apswap` | Approve + swap (2 EOA txs) | 180,347 | 0.008378968 | `derived` (sum of 2 txs); `derived` |
| arbitrum | `wd_arb` | Arbitrum→L1 withdrawal scenario | 77,583 | — | `pending` (gas RPC scenario estimate); no USD |
| arbitrum | `kc` | Key change | — | — | Not applicable |
| arbitrum | `act4` | Fourth key activation | — | — | Not applicable |
| arbitrum | `eth1` | ETH after 1 change | 21,000 | 0.000975665 | `historical-measurement`; `derived` |
| arbitrum | `erc20_1` | USDC after 1 change | 44,855 | 0.002083975 | `historical-measurement`; `derived` |
| arbitrum | `apswap1` | Approve + swap after 1 change | 180,347 | 0.008378968 | `derived` (sum of 2 txs); `derived` |
| arbitrum | `kc2` | Second key change | — | — | Not applicable |

**Same-key-count Safe comparator snapshot (ETH send before key changes, 2026-11-04):**

| Network | DC gas / USD p50 | DC4 gas / USD p50 | Safe 2/3 gas / USD p50 | Safe 2/4 gas / USD p50 |
|---|---:|---:|---:|---:|
| ethereum | 64,331 / 0.011827038 | 65,151 / 0.011977792 | 65,602 / 0.012060707 | 65,578 / 0.012056295 |
| base | 64,343 / 0.000917389 | 65,163 / 0.000929411 | 73,837 / 0.001050596 | 73,849 / 0.001050767 |
| arbitrum | 64,343 / 0.002989392 | 65,163 / 0.003027490 | 73,849 / 0.003431044 | 73,837 / 0.003430486 |

**Historical annual usage profiles (Year 1 and Year 2, 2026-11-04 snapshot; gas / USD p50 / `×EOA` USD ratio):**

| Network | Year | Profile | EOA gas / USD | DC gas / USD / ×EOA | DC4 gas / USD / ×EOA | WK gas / USD / ×EOA | WW gas / USD / ×EOA |
|---|---:|---|---:|---:|---:|---:|---:|
| ethereum | 1 | minimum | 21,000 / 0.003860779 | 129,902 / 0.023882046 / 6.185810 | 191,874 / 0.035275390 / 9.136857 | 137,029 / 0.025192321 / 6.525190 | 148,642 / 0.027327332 / 7.078190 |
| ethereum | 1 | light | 743,218 / 0.136638133 | 1,324,229 / 0.243455053 / 1.781750 | 1,397,585 / 0.256941307 / 1.880451 | 1,431,232 / 0.263127195 / 1.925723 | 1,616,321 / 0.297155186 / 2.174760 |
| ethereum | 1 | medium | 3,667,980 / 0.674345802 | 5,573,307 / 1.024633770 / 1.519449 | 5,684,037 / 1.044991109 / 1.549637 | 6,008,534 / 1.104648792 / 1.638104 | 6,725,519 / 1.236464076 / 1.833576 |
| ethereum | 1 | heavy | 18,339,900 / 3.371729008 | 27,366,027 / 5.031152136 / 1.492158 | 27,671,781 / 5.087363982 / 1.508829 | 29,513,798 / 5.426012620 / 1.609267 | 33,005,855 / 6.068015569 / 1.799675 |
| ethereum | 2 | minimum | 21,000 / 0.003860779 | 64,154 / 0.011794497 / 3.054952 | 64,937 / 0.011938449 / 3.092238 | 71,274 / 0.013103485 / 3.394000 | 82,847 / 0.015231143 / 3.945095 |
| ethereum | 2 | light | 743,218 / 0.136638133 | 1,255,772 / 0.230869464 / 1.689642 | 1,267,772 / 0.233075624 / 1.705788 | 1,362,613 / 0.250511823 / 1.833396 | 1,547,818 / 0.284561140 / 2.082589 |
| ethereum | 2 | medium | 3,667,980 / 0.674345802 | 5,496,026 / 1.010425918 / 1.498379 | 5,544,716 / 1.019377411 / 1.511654 | 5,930,503 / 1.090303055 / 1.616831 | 6,648,156 / 1.222241148 / 1.812484 |
| ethereum | 2 | heavy | 18,339,900 / 3.371729008 | 27,242,762 / 5.008490280 / 1.485437 | 27,482,828 / 5.052625608 / 1.498527 | 29,386,711 / 5.402648102 / 1.602338 | 32,882,316 / 6.045303339 / 1.792939 |
| base | 1 | minimum | 21,000 / 0.000299372 | 129,902 / 0.001847992 / 6.172892 | 191,898 / 0.002733911 / 9.132148 | 137,029 / 0.001950185 / 6.514250 | 148,642 / 0.002115549 / 7.066619 |
| base | 1 | light | 739,994 / 0.010523124 | 1,321,137 / 0.018817811 / 1.788234 | 1,394,397 / 0.019868932 / 1.888121 | 1,428,008 / 0.020349981 / 1.933835 | 1,613,025 / 0.022984624 / 2.184201 |
| base | 1 | medium | 3,649,704 / 0.051892075 | 5,555,595 / 0.079123162 / 1.524764 | 5,665,773 / 0.080715699 / 1.555453 | 5,990,258 / 0.085354621 / 1.644849 | 6,706,955 / 0.095560500 / 1.841524 |
| base | 1 | heavy | 18,248,520 / 0.259460376 | 27,277,515 / 0.388492340 / 1.497309 | 27,580,413 / 0.392911234 / 1.514340 | 29,422,418 / 0.419242268 / 1.615824 | 32,913,035 / 0.468949266 / 1.807402 |
| base | 2 | minimum | 21,000 / 0.000299372 | 64,154 / 0.000914707 / 3.055418 | 64,937 / 0.000926205 / 3.093824 | 71,274 / 0.001016801 / 3.396445 | 82,847 / 0.001181597 / 3.946918 |
| base | 2 | light | 739,994 / 0.010523124 | 1,252,596 / 0.017844897 / 1.695779 | 1,264,620 / 0.018021270 / 1.712540 | 1,359,413 / 0.019376300 / 1.841307 | 1,544,522 / 0.022012248 / 2.091798 |
| base | 2 | medium | 3,649,704 / 0.051892075 | 5,477,894 / 0.078020276 / 1.503510 | 5,526,728 / 0.078736533 / 1.517313 | 5,912,371 / 0.084249096 / 1.623545 | 6,629,592 / 0.094462410 / 1.820363 |
| base | 2 | heavy | 18,248,520 / 0.259460376 | 27,152,102 / 0.386712469 / 1.490449 | 27,392,888 / 0.390244186 / 1.504061 | 29,296,051 / 0.417448861 / 1.608912 | 32,789,496 / 0.467195986 / 1.800645 |
| arbitrum | 1 | minimum | 21,000 / 0.000975665 | 129,890 / 0.006034723 / 6.185238 | 191,898 / 0.008915631 / 9.138000 | 137,041 / 0.006366960 / 6.525762 | 148,642 / 0.006905946 / 7.078190 |
| arbitrum | 1 | light | 755,824 / 0.035115779 | 1,336,931 / 0.062114161 / 1.768839 | 1,410,323 / 0.065523972 / 1.865941 | 1,443,706 / 0.067074955 / 1.910109 | 1,628,867 / 0.075677583 / 2.155088 |
| arbitrum | 1 | medium | 3,744,684 / 0.173978990 | 5,650,419 / 0.262519933 / 1.508917 | 5,761,185 / 0.267666150 / 1.538497 | 6,084,554 / 0.282689957 / 1.624851 | 6,801,923 / 0.316019107 / 1.816421 |
| arbitrum | 1 | heavy | 18,723,420 / 0.869894951 | 27,751,683 / 1.289350392 / 1.482191 | 28,057,473 / 1.303557475 / 1.498523 | 29,893,754 / 1.388871566 / 1.596597 | 33,387,923 / 1.551211565 / 1.783217 |
| arbitrum | 2 | minimum | 21,000 / 0.000975665 | 64,154 / 0.002980611 / 3.054952 | 64,937 / 0.003016990 / 3.092238 | 71,262 / 0.003310851 / 3.393429 | 82,823 / 0.003847978 / 3.943952 |
| arbitrum | 2 | light | 755,824 / 0.035115779 | 1,268,282 / 0.058924711 / 1.678012 | 1,280,426 / 0.059488924 / 1.694080 | 1,375,075 / 0.063886341 / 1.819306 | 1,559,968 / 0.072476518 / 2.063930 |
| arbitrum | 2 | medium | 3,744,684 / 0.173978990 | 5,572,298 / 0.258890411 / 1.488056 | 5,621,564 / 0.261179322 / 1.501212 | 6,006,631 / 0.279069635 / 1.604042 | 6,722,988 / 0.312351767 / 1.795342 |
| arbitrum | 2 | heavy | 18,723,420 / 0.869894951 | 27,624,122 / 1.283423875 / 1.475378 | 27,867,068 / 1.294711209 / 1.488354 | 29,767,351 / 1.382998850 / 1.589846 | 33,256,476 / 1.545104503 / 1.776197 |

### Historical derived design deltas

All entries below summarize pre-integration design deltas relative to the historical prototype upper-bound baseline (which included an inline quantum canary); every delta is `derived` or `estimate` (`pending` final integrated measurement):

| # | Design delta | Section | Estimated spend delta (gas) | Estimation basis |
|---:|---|---|---:|---|
| 1 | Canary removal | [Specification §6.1](spec/spec-part-02.md#61-reserve-at-creation) | `<= 0` (removes instructions and first-spend external read) | Prototype source comparison |
| 2 | `validUntil` (`5 B`) in calldata and digest | [Specification §5.6](spec/spec-part-02.md#56-compact-calldata-format), [§5.7](spec/spec-part-02.md#57-signature-domains) | `~+110` (`80` calldata + hash + check) | `16 gas` per non-zero byte (`estimate`) |
| 3 | EIP-191 `0x00` envelope | [Specification §5.7](spec/spec-part-02.md#57-signature-domains) | `~+60` (`54 B` Keccak-256) | `30 + 6/word` Keccak cost (`estimate`) |
| 4 | Lightweight `Executed` event | [Specification §4.5](spec/spec-part-01.md#45-cost-optimisations-considered) | `-680` | Prototype differential measurement |
| 5 | Overflow checks, reserved bits, canonical value encoding | [Specification §5.4](spec/spec-part-02.md#54-state-word), [§5.6](spec/spec-part-02.md#56-compact-calldata-format) | `~+50–80` | Instruction `estimate` |
| 6 | Signer `REPLACE`: `+97 B` (`op` + 3 words), event, PQ anchor read; one `Discover` `LOG2` per `REPLACE`/`ADD` block | [Specification §7.4](spec/spec-part-03.md#74-key-replacement-and-deferred-delivery), [§7.10](spec/spec-part-03.md#710-errors-and-events) | `pending` (`Discover`: `+1,125` per `REPLACE`/`ADD` block, `0` on `REMOVE`, `INIT_RESERVE`, and curve spend) | Full-frame measurement required; `LOG2` = `375 + 2 × 375` gas (`derived`) |
| 7 | `32 B` tail `X` always present (even without reserve) | [Specification §5.3](spec/spec-part-02.md#53-configuration-commitment) | `+715` without reserve (`DC B − DC0`); `0` with reserve | Prototype `DC B` vs `DC0` frames |
| 8 | Hybrid `initialize` + `Configured` + `n` `Discover` logs in first op, extended `GlauxEntry` prefix, two storage slots, single forwarding `CALL` | [Specification §5.8](spec/spec-part-02.md#58-atomic-creation-with-full-proofs), [§7.10](spec/spec-part-03.md#710-errors-and-events) | `pending` (`Discover`: `+3,375` at `n = 3`, `+4,500` at `n = 4` on birth; `0` on curve spend) | Full-frame birth measurement required (`derived`) |
| 9 | Renamed typehashes; account moved to EIP-191 envelope | [Specification §5.7](spec/spec-part-02.md#57-signature-domains) | `~0` | Structural equivalence (`estimate`) |
| 10 | ERC-4337 `expectedConfig` + `expectedUpdateNonce` (`+34 B`) parsed/checked in both phases | [Specification §7.2](spec/spec-part-03.md#72-erc-4337-spending) | `pending` (`0` on native path) | ERC-4337 measurement required |
| 11 | `INIT_RESERVE`/certificate also write PQ anchor; module forwarding checks code and advances packed epoch | [Specification §5.5](spec/spec-part-02.md#55-write-invariants), [§6.5](spec/spec-part-02.md#65-spending-after-migra) | `pending` | Cold-path measurement required |
| 12 | `pqRoot` as first field of PQ spend digest | [Specification §5.7](spec/spec-part-02.md#57-signature-domains), [§7.8](spec/spec-part-03.md#78-migra-spending-and-module-replacement) | `0` on curve spend; PQ spend: `0 B` extra calldata, `+6` gas Keccak list cost | Keccak `30 + 6/word` (`derived`) |
| 13 | PQ openings against PQ anchor only | [Specification §5.6](spec/spec-part-02.md#56-compact-calldata-format), [§7.7](spec/spec-part-03.md#77-post-quantum-certificate-and-conservative-addition) | `0` on curve spend; PQ ops: `-(33 + 32n) B` per opening and fewer Keccak calls | Grammar [§5.6](spec/spec-part-02.md#56-compact-calldata-format) |
| 14 | Ordinary key possession proofs at creation | [Specification §5.8](spec/spec-part-02.md#58-atomic-creation-with-full-proofs) | `pending` full frame (analytical per-seat model: `4,905` kind 3, `5,526` kind 4, `9,471` kind 1, `16,486`–`51,384` kind 2) | Calldata `16/B`, `P-256` `6,900`, `ecrecover` `3,000`, Keccak |
| 15 | Post-quantum proofs at creation, conservative additions, and certificates | [Specification §5.8](spec/spec-part-02.md#58-atomic-creation-with-full-proofs), [§6.2](spec/spec-part-02.md#62-reserve-vector-and-epoch) | Final format: `7,889 B` per fingerprint; `pending` full frame | Format size and [§6.6](spec/spec-part-02.md#66-post-quantum-cost-references) |
| 16 | `ROTATED` and `commitmentHigh` from hybrid `initialize`, decoder/self-call, and birth in 4337 validation | [Specification §5.4](spec/spec-part-02.md#54-state-word), [§7.2](spec/spec-part-03.md#72-erc-4337-spending) | `pending` | Full-frame measurement required |
| 17 | Signed `minCallGas` (`uint32`) per `Calls` element and gas guard before each `CALL` | [Specification §7.1](spec/spec-part-03.md#71-native-spending) | `+4 B` per `Calls` element; gas `pending` | Calldata layout and full-frame measurement |
| 18 | Per-seat voting | [Specification §5.7](spec/spec-part-02.md#57-signature-domains) | `0 B` calldata; `+192` gas Keccak list cost; `+132 B` prototype bytecode; full delta `pending` | Keccak list cost and prototype bytecode delta |

For `DC4` ETH send (`derived` estimate combining rows 1–5): `65,239 + 110 + 60 − 680 + 80 ≈ 64,810` gas (vs `65,578` gas for Safe ECDSA 2-of-4), rising by ~276 gas with zero-free signatures.
