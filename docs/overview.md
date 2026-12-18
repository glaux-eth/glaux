# Overview

glaux is an EVM smart account for one holder. The holder can change signing devices and wallet software without moving assets to a new address. It runs on today's Ethereum L1 and EVM L2s with existing precompiles, including its post-quantum paths, so it needs no hard fork.

---

## Design goals and non-goals

### Problems glaux solves

A seed phrase solves one recovery problem. After a device fails, the same secret can restore all the keys derived from it. After a theft, the same property works for whoever copied the seed. Restoring it cannot revoke the copy or undo a finalized transfer.

Separate wallets can isolate daily spending, app interactions and savings. A shared seed can still expose all three in one leak. With separate seeds, each backup needs its own storage, duplication or splitting, and recovery test. Putting them all in one place recreates the shared risk.

The [wallet comparison](comparison.md#where-glaux-stands) distinguishes four design choices that matter during recovery.

- **Single-owner or `1-of-n` passkey accounts** let one enrolled credential spend alone. Some also let it authorize an upgrade.
- **EIP-7702 delegation** gives an existing EOA programmable behavior. The underlying `secp256k1` key can replace that delegation.
- **Service-cosigned, MPC and enclave wallets** can make signing or recovery depend on a provider. If that path needs a provider share, an outage can interrupt it.
- **Chain-bound multisigs** enforce multiple votes locally. When each network requires a fresh vote, a key retired on one network may still be needed elsewhere.

### What sets glaux apart

**Replace keys at the same address.** Any two of three or four equal classical keys can authorize a built-in spend or replace a missing key. The incoming key proves possession separately. A phone key, passkey, hardware wallet or software signer can each supply one vote. A signer may have its own seed. The core requires no account-wide seed. Clients must check for shared seeds across signers. [Key types](spec/spec-part-02.md#52-key-types), [key replacement](spec/spec-part-03.md#74-key-replacement-and-deferred-delivery)

**Recover after losing a phone.** A device key and synced passkey (`A+B`) can serve as the daily pair. Two independent signers (`C+D`) outside the phone and sync account can replace both in two signed changes. If one unlocked device or session can use `A+B`, they form a single compromise domain. Someone controlling both can spend first. [Custody profiles](client-guidance.md#custody-profiles)

**Recover after losing the wallet app.** The account address or `BirthSegment` is a public recovery record. Another client can use it with logs and transaction calldata to reconstruct published changes. Keep copies of unpublished changes and creation proofs. A signer can still depend on a particular app or domain. [Recovery requirements](spec/spec-part-03.md#79-recovery)

**Use a network for the first time after changing keys.** With matching deployments and creation data, the same `CREATE2` address can receive assets before initialization. In the [local recovery test](../scripts/recovery/tests/test_e2e_anvil.py), a client submits the original proofs, replays two signed replacements with `updateAndSpend` and spends with the current pair in one transaction. The spend binds to the destination network and a submitter pays gas there. A retired key retains its vote wherever the update has yet to arrive. [Evidence and open tests](evidence.md#verification-matrix)

**Change policy or cryptography.** The holder can enable a [spending module](#opt-in-contracts) without changing the address. With two usable reserve keys (`m >= 2`), the holder can authorize `MIGRA` or [replace the core](#core-upgrade-channel) without classical signatures. A hybrid account retains classical spending until each network applies the migration. A native `n = 0` account starts directly in post-quantum mode. [Post-quantum design](post-quantum.md)

### Non-goals

The immutable core intentionally excludes features that introduce privileged roles, delays, or external dependencies ([Specification §1.3](spec/spec-part-01.md#13-non-goals)):

- **No core spending limits, roles, or waiting periods.** The account defaults to ERC-7579 OFF and executes zero third-party `DELEGATECALL`s. Wallets can implement device-level protections in client software. Holders can opt into `Glaux7579Adapter` or a direct spending policy module, subject to separate qualification. [Specification §1.3](spec/spec-part-01.md#13-non-goals)
- **No single-key recovery or underlying EOA key.** Recovery needs two usable keys from the same group. One classical key and one reserve key cannot combine. [Recovery by key count](client-guidance.md#keys-left-and-what-can-be-recovered)
- **No Ethereum L1 registry, remote lock, or vetoes.** Each network maintains its own state independently, and authorized changes apply immediately upon delivery ([Specification §1.2](spec/spec-part-01.md#12-requirements), [§1.3](spec/spec-part-01.md#13-non-goals)).
- **No transaction privacy.** Public keys and calls appear in calldata as on ordinary EVM accounts ([Specification §1.3](spec/spec-part-01.md#13-non-goals), [§10.4](spec/spec-part-04.md#104-limits-and-qualification-gates)).
- **No MPC threshold signatures.** Every slot holds an individual key verified on chain ([Specification §1.3](spec/spec-part-01.md#13-non-goals)).
- **No project-operated key backend and no gas subsidy.** Anyone can send transactions, and the account itself can bear the gas cost in the target network's native currency through the ERC-4337 EntryPoint (unless a paymaster pays) or via a refund call in a native batch; the project does not pay users' gas and runs no required backend ([Specification §1.3](spec/spec-part-01.md#13-non-goals), [§7.1](spec/spec-part-03.md#71-native-spending), [§7.2](spec/spec-part-03.md#72-erc-4337-spending)).

### Architectural rationale and contract-vs-client boundary

glaux separates its minimal, administrator-free authorization kernel from optional policy modularity:

- **Default personal mode (ERC-7579 off).** The contract checks distinct key material. The client must assess whether a single device, backup or service controls two signatures. [Signer independence](threat-model.md#correlated-key-quorum-and-third-party-supplied-key-assurance)
- **Opt-in modular mode (ERC-7579 ON).** Holders can enable the external singleton `Glaux7579Adapter` through `OP_SET_MODULE = 5` with two classical votes (standalone `config` only, never inside `updateAndSpend`), or with post-quantum authorization through `MIGRA`, `SEL_PQ_MODULE`, or the `n = 0` birth commitment. Module policies can include spending limits, timelocks, or role-based execution. Compatibility with specific third-party ERC-7579 modules is not yet verified.

The core checks the calldata format, binds votes to key slots and enforces each signed `minCallGas`. Ordinary classical spending checks a single storage word (`STATE_SLOT`). The clone has no underlying EOA root key. The core rejects EIP-7702 delegation designators (`0xef0100`) as module targets. [Dispatch rules](spec/spec-part-02.md#510-dispatch-and-standard-interfaces), [native spending](spec/spec-part-03.md#71-native-spending)

Clients verify the intended signers and deployment independently. The [offline Python verifier](client-guidance.md#14-verify-counterfactual-addresses-and-all-birth-proofs-offline-before-funding) and the [SDK](sdk.md) (`verifyAddressClaim` or `glaux-sdk verify-address`) check the counterfactual address and all classical and `SLH-DSA` creation proofs. To identify current authority, a client must also check subsequent changes against the account's stored commitments. [Reconstruction](#recovery-from-the-chain-without-a-project-server)

## Architecture and deterministic deployment

Different clients can operate the same account on networks with matching deployments.

```mermaid
flowchart TD
  A["Mobile wallet client"] --> K["Compatible client implementations"]
  B["Desktop or CLI wallet"] --> K
  C["Independent recovery client"] --> K
  K --> G["glaux account · two keys from the active group"]
  G --> NetworkA["Qualified network A"]
  G --> NetworkB["Qualified network B"]
  G --> FutureNetwork["Later eligible network"]
```

*Applications and signing instruments are replaceable. The account address stays the same across eligible networks once canonical deployments exist.*

### Components

No core component has an owner, an administrator function, a pause switch, or a global registry. The immutable core splits verification and execution across `GlauxAccount`, `GlauxCold`, and `GlauxChecks`. [`codehash.lock`](../codehash.lock) records runtime and initcode hashes. [Evidence](evidence.md#candidate-contract-sizes) tracks measured sizes at release freeze.

| Component | Role | Deployment |
|---|---|---|
| `GlauxAccount` | Shared immutable account implementation reached by every clone via `DELEGATECALL`. Handles dispatch, ordinary classical spending, ERC-4337 and ERC-1271 wrappers, `decodeValidation`, the zero-state guard and hybrid body of account initialization, receive hooks, views, module dispatch guarded by the 8-slot core frame guard (`_moduleFrameFault`) and `INIT_POLICY_SLOT`-bound epoch kill-switch, the re-entry lock, and execution of signed batches (including built-in post-quantum spend) ([Specification §5.1](spec/spec-part-02.md#51-components-and-addresses), [§5.10](spec/spec-part-02.md#510-dispatch-and-standard-interfaces)). | `CREATE2` via the deterministic deployment proxy, fixed published salt ([Specification §5.1](spec/spec-part-02.md#51-components-and-addresses)). |
| `GlauxCold` | Immutable cold runtime for classical configuration blocks (including `OP_SET_MODULE = 5`), PQ certificates, `MIGRA`, post-quantum module changes (`SEL_PQ_MODULE`), staged `updateAndSpend`, `SEL_PUBLISH` (`publishConfig`), classical birth proofs, native `n = 0` PQ birth, and both upgrade tags ([Specification §5.1](spec/spec-part-02.md#51-components-and-addresses)). | `CREATE2` via the deterministic deployment proxy, fixed published salt ([Specification §5.1](spec/spec-part-02.md#51-components-and-addresses)). |
| `GlauxChecks` | Stateless, pure verification helper of the core, reached only via `STATICCALL`. Evaluates grammar, digests, openings, quorum predicates, and signatures for cold and post-quantum paths, hosts the core's sole `SLH-DSA` verification driver, and serves the static ERC-1271 relay. Holds no storage, emits no logs, rejects value, and calls only fixed verification backends and precompiles (`0x01`, `0x02`, `0x100`). Before writing state or emitting events, the calling runtime recomputes and cross-checks values returned by `GlauxChecks` ([Specification §5.1](spec/spec-part-02.md#51-components-and-addresses), [§5.6](spec/spec-part-02.md#56-compact-calldata-format)). | `CREATE2` via the deterministic deployment proxy, fixed published salt ([Specification §5.1](spec/spec-part-02.md#51-components-and-addresses)). |
| Account clone | An EIP-1167-derived minimal proxy that returns immediately on empty calldata and delegates all other calls to `GlauxAccount` ([Specification §5.1](spec/spec-part-02.md#51-components-and-addresses), [§5.9](spec/spec-part-02.md#59-receiving-assets)). | `CREATE2` via the deterministic deployment proxy, using the creation configuration commitment as salt ([Specification §5.1](spec/spec-part-02.md#51-components-and-addresses)). |
| `GlauxEntry` | Stateless entry contract with no permissions. Creates a clone if absent, initializes it if uninitialized, and forwards the first operation atomically in one transaction. Serves as the ERC-4337 factory and is designed to serve as the factory called by ERC-6492 verifiers ([Specification §5.1](spec/spec-part-02.md#51-components-and-addresses), [§5.8](spec/spec-part-02.md#58-atomic-creation-with-full-proofs)). | `CREATE2` via the deterministic deployment proxy, fixed published salt ([Specification §5.1](spec/spec-part-02.md#51-components-and-addresses)). |
| `P256Verifier` (`P256SoftVerifier` in the specification) | Vendored MIT-licensed software P-256 verifier used as a fallback on networks where precompile `0x100` is unavailable ([Specification §5.1](spec/spec-part-02.md#51-components-and-addresses), [§5.2](spec/spec-part-02.md#52-key-types)). | `CREATE2` via the deterministic deployment proxy, fixed published salt ([Specification §5.1](spec/spec-part-02.md#51-components-and-addresses)). |
| `GlauxSlhVerifier` | Stateless verifier for Pure `SLH-DSA-SHA2-128s` (FIPS 205) with empty context: `2,058 B` runtime, storage-free, SHA-256 precompile only, tested against the NIST ACVP vectors ([Specification §5.1](spec/spec-part-02.md#51-components-and-addresses), [§6.1](spec/spec-part-02.md#61-reserve-at-creation)). | `CREATE2` via the deterministic deployment proxy, fixed published salt ([Specification §5.1](spec/spec-part-02.md#51-components-and-addresses)). |

### Opt-in contracts

The six shared core contracts above have a separate deployment manifest. The following extensions are off by default and each needs its own audit and qualification. The local contracts are pinned in [`codehash.lock`](../codehash.lock) with `canonical: false`. The local extensions shipped by `v0.11.0` and are outside the frozen core audit scope. [SDK builders and client checks](sdk.md#opt-in-contracts-and-client-checks)

| Component | Role | Authority and limits |
|---|---|---|
| `Glaux7579Adapter` `1.1.0` | Singleton adapter in `MODULE_SLOT` for ERC-7579 validators, executors and hooks. | The account must authorize an aggregator with `setAggregator`. State is scoped by mode, module epoch and `initPolicyHash`. |
| `GlauxClassicalPolicyValidator` | Installs as both validator and hook in `Glaux7579Adapter`. | Applies policy to the adapter route. The core quorum retains its spending authority. |
| `GlauxCoreReplacementV2` | An opt-in `SEL_UPGRADE` target with a pluggable `IPqCoreVerifier`. | Requires a [reserve-authorized upgrade](#core-upgrade-channel). |
| `FalconSessionValidator` | Validator installed inside the adapter. | A Falcon-512 session binds a destination, expiry and native spending limits. Its verifier needs separate qualification. |
| [`GlauxClassicalPolicyModule`](glossary.md#glauxclassicalpolicymodule) | Before `MIGRA`, enforces rolling 24-hour asset and counterparty caps. Approvals must start from zero. They reserve capacity until revocation and count against the cap for a full window afterward. Larger transfers can queue for 1 hour to 30 days. | An optional guardian can freeze module spending or cancel a queued transfer. The core quorum can still spend and can explicitly lift the freeze. |
| `GlauxPqDailyModule` | In `MODE_PQ`, verifies EIP-712 daily authorizations with per-operation limits and fixed-period token and fee caps. | Uses a pinned verifier or aggregator for its enrolled signer set. [Daily aggregation](pq-daily-aggregation.md) |
| `GlauxPqPolicyModule` | In `MODE_PQ`, enforces rolling 24-hour spending and fee limits with a 1-hour to 30-day delay queue for allowlisted transfers. | Only the reserve can lift the emergency freeze within the same module epoch. |
| `StarkBatchAggregator` | Experimental EntryPoint v0.7 `IAggregator` for registered batches. | Checks membership. Signature validity depends on the external proof verifier. [Batch specification](pq-stark-aggregator-spec.md) |
| `Poseidon2DeepFriBatchVerifier` | Standalone experimental STARK verifier using Goldilocks `Fp²` DEEP-ALI with deduplicated Merkle FRI and a Keccak-256 transcript, with no pairings. `11,225 B` runtime, identical on Prague and Osaka. Direct `verifyExperimentalPreimageProof` calls measured `1.02M` to `1.73M` gas across three parameter sets. [Design and measurements](poseidon2-deep-fri.md) | Proves knowledge of a Poseidon2 preimage of a pinned commitment. It is not zero-knowledge and can disclose its witness. It does not verify `SLH-DSA` signatures. Never use it alone for authorization. |
| [`GlauxStarkDailyValidator`](glossary.md#glauxstarkdailyvalidator) | ERC-7579 validator that checks signer IDs in the account's active namespace before returning the pinned aggregator. | One to four enrolled keys and a threshold of one or two. The aggregator delegates batch proof verification to its pinned verifier. |
| [`TransparentFriBatchVerifier`](glossary.md#transparentfribatchverifier) | Experimental Goldilocks FRI proximity and boundary checks with configurable proof-of-work grinding. [Reference prover](../scripts/stark/fri_batch_prover.py) and [gas benchmark](../scripts/stark/benchmark_fri_params.py) | Anyone can prove any header. It cannot authenticate `SLH-DSA` signatures. Never use it alone for authorization. No STARK verifier, proof program or parameter set is qualified. |
| [`GlauxKeystoreAnchor`](glossary.md#glauxkeystoreanchor) | Records ordered L1 checkpoints for reserve rotations and migration. Enrollment requires `m >= 2` at creation. | Two distinct current `SLH-DSA` keys authorize each step. [Keystore proofs](l1-l2-keystore-proofs.md) |
| [`GlauxL2KeystoreAdapter`](glossary.md#glauxl2keystoreadapter) | Verifies account and storage proofs against the L1 state root returned by `IL1StateRootOracle`. The OP Stack and Arbitrum oracles authenticate an L1 state root through rollup derivation. Wait for the destination L2 block containing the import to reach finality before relying on the checkpoint. | [Finality requirements](l1-l2-keystore-proofs.md#5-what-proves-ethereum-finality) |
| `GlauxL1Header` | Parses and validates the RLP-encoded execution header and extracts its state root, block number and timestamp. | Shared library for the two oracles. |
| `GlauxOpStackL1StateRootOracle` | Authenticates an L1 header against the origin hash from the OP Stack `L1Block` predeploy. | Caches the root while that origin is current. |
| `GlauxArbitrumL1StateRootOracle` | Authenticates an L1 header against the block hash delivered by the aliased L1 pusher. | The constructor checks the ArbSys chain ID against `block.chainid`. |
| `GlauxArbitrumL1BlockHashPusher` | Sends a recent Ethereum block hash through the Arbitrum Inbox. | Uses the L1 `blockhash` opcode. |
| [`GlauxPqAccountFactsLens`](glossary.md#glauxpqaccountfactslens), `GlauxPqAccountFactsShim`, `GlauxPqAccountFactsAdapter` | Standalone lens, single-account shim and ERC-7579 fallback handler for the proposed [`IPostQuantumAccount` interface](https://github.com/ethereum/ERCs/pull/2327). | They read `isPqMode()` and `pqRoot()`. A dormant reserve still leaves classical spending active. Inspect installed modules separately. |
| `Glaux7851Shell`, `Glaux7851Migration`, `Glaux8151VouchModule`, `Glaux7851AccountFactsLens` | Experimental same-address EOA-to-PQ migration suite (`0xA7` self-delegation shell, atomic migration coordinator, EIP-8151 ecRecover vouch module, and lens). The module supports call-scoped vouches and relayable vouches via `IRelayableVouches`. Its `isValidSignature` returns `0xffffffff`. [Migration guide](eip7851-migration.md) | Targets draft EIP-7851 and EIP-8151 (not active on any live network; tested in local simulation only). The switch applies per chain. |
| [`CompactModule v2`](https://github.com/glaux-eth/pq-compact-module) *(external companion)* | Experimental Falcon-512 singleton (off by default) for daily post-quantum spending via ERC-4337 v0.7, with optional paymasters, published in the separate [`glaux-eth/pq-compact-module`](https://github.com/glaux-eth/pq-compact-module) repository (archived read-only benchmark reference). Local tests in this repository exercise the module interface with mocks and fixtures. | The candidate supports a code-hash-pinned module through `n = 0` birth, `MIGRA`, or `SEL_PQ_MODULE`. |

**Token calls and fees.** The classical policy, PQ daily and PQ policy modules bind the gas fields and `paymasterAndData` to each signed ERC-4337 operation. For supported ERC-20 calls to contracts, they accept successful empty returns or a single 32-byte word equal to one. [Policy accounting](#modules-upgrades-and-spending-limits) covers allowances and emergency fees. The daily module has fixed-period fee caps.

### Deterministic deployment and reproducible bytecode

Deployment of the six shared core contracts is network independent. None of their constructors reads `chainId`, block fields, account balances, or `msg.sender` ([Specification §5.1](spec/spec-part-02.md#51-components-and-addresses)). The constructors of `GlauxChecks`, `GlauxCold`, and `GlauxAccount` each pin the software P-256 verifier by requiring `EXTCODEHASH(P256SoftVerifier) == P256_SOFT_HASH`, and the `GlauxChecks` constructor also pins the SLH-DSA verifier by requiring `EXTCODEHASH(GlauxSlhVerifier) == SLH_VERIFIER_HASH`. In addition, the `GlauxCold` constructor verifies the exact runtime `EXTCODEHASH` of `GlauxChecks`, and the `GlauxAccount` constructor verifies the exact runtime `EXTCODEHASH` of both `GlauxCold` and `GlauxChecks`. These checks run only at construction and add no runtime bytecode ([Specification §5.1](spec/spec-part-02.md#51-components-and-addresses)). Because those expected hashes are compile-time constants and every constructor takes only deterministic addresses, anyone can publish the components in order (`GlauxSlhVerifier` and `P256SoftVerifier`, then `GlauxChecks`, `GlauxCold`, `GlauxAccount`, and `GlauxEntry`) through the deterministic deployment proxy and obtain identical addresses on every eligible EVM network ([Specification §5.1](spec/spec-part-02.md#51-components-and-addresses)).

Bytecode must be reproducible from source alone. The canonical build pins Foundry 1.7.1, `solc` 0.8.28 (with optimizer enabled at 10,000 runs, metadata hash disabled, EVM target `prague`, legacy pipeline) for the core contracts, `solc` 0.8.21 for the vendored software P-256 verifier, and Python 3.12 for offline verification and tests ([Specification §5.1](spec/spec-part-02.md#51-components-and-addresses)). A code-hash lock in CI fails the build if any contract bytecode hash changes without an explicit lock update ([Specification §5.1](spec/spec-part-02.md#51-components-and-addresses)).

### Interface surface

`GlauxAccount` exposes 13 public ABI functions and 11 compact selectors. The `pqRoot()` and `isPqMode()` views form the ERC-165 interface `0xc73bddda`. Forwarded ERC-1271 validation runs in static context and carries the original sender in a trailing 20-byte suffix. [Specification §5.10](spec/spec-part-02.md#510-dispatch-and-standard-interfaces)

---

## Keys, threshold, and the configuration commitment

### Threshold and the optional fourth key

A hybrid account has three or four equal classical slots. The contract rejects duplicate key material even if the same P-256 point or secp256k1 address appears under two different key types. It cannot tell whether two distinct keys share a device. Native `n = 0` accounts have no classical slots. [Specification §5.2](spec/spec-part-02.md#52-key-types)

A three-key account can add an optional fourth key at any time as an extra safeguard, raising redundancy so the account survives the loss of two keys while keeping the threshold at two ([Specification §7.6](spec/spec-part-03.md#76-fourth-key-addition-and-removal)). This post-creation `ADD` requires two valid current signatures plus a possession proof from the incoming fourth key ([Specification §7.4](spec/spec-part-03.md#74-key-replacement-and-deferred-delivery), [Specification §7.6](spec/spec-part-03.md#76-fourth-key-addition-and-removal)). The fourth slot can later be removed by two current signatures without touching the post-quantum reserve; removing a different slot requires removing slot 3 and replacing the retired slot with slot 3's key in two chained blocks ([Specification §7.6](spec/spec-part-03.md#76-fourth-key-addition-and-removal)). No operation takes an account below three keys or above four ([Specification §7.6](spec/spec-part-03.md#76-fourth-key-addition-and-removal)).

### Key types: today and later

The classical key-type list is closed; no specification path adds another classical key type to an existing account ([Specification §5.2](spec/spec-part-02.md#52-key-types), [Specification §7.4](spec/spec-part-03.md#74-key-replacement-and-deferred-delivery)). Each slot holds one of four types, in any mix, including all slots of one type ([Specification §5.2](spec/spec-part-02.md#52-key-types), [Specification §9](spec/spec-part-03.md#9-device-compatibility)):

| Type | Curve | Intended device class | Verification rules |
|---|---|---|---|
| Raw P-256 | NIST P-256 | Device secure elements and hardware keys signing raw digests ([Specification §9](spec/spec-part-03.md#9-device-compatibility)). | Verified via precompile `0x100` (EIP-7951 / RIP-7212). A [two-vector probe](#keys-and-signature-checks) determines when to use the pinned software fallback ([Specification §5.2](spec/spec-part-02.md#52-key-types)). |
| WebAuthn P-256 | NIST P-256 | Passkeys in password managers and FIDO2 security keys ([Specification §9](spec/spec-part-03.md#9-device-compatibility)). | Rebuilds the `clientDataJSON` prefix around the base64url challenge without an on-chain JSON parser. Requires both user-presence (`UP`) and user-verification (`UV`) flags, limits `clientDataJSON` to 2,048 bytes, and ignores `rpIdHash` and `signCount` ([Specification §5.2](spec/spec-part-02.md#52-key-types)). |
| Raw secp256k1 | secp256k1 | Client-managed software keys ([Specification §9](spec/spec-part-03.md#9-device-compatibility)). | `ecrecover` over EIP-2098 compact signatures with low `s` and non-zero address ([Specification §5.2](spec/spec-part-02.md#52-key-types)). |
| secp256k1 with an EIP-712 envelope | secp256k1 | Software and hardware wallets that do not sign raw digests directly ([Specification §5.2](spec/spec-part-02.md#52-key-types), [Specification §9](spec/spec-part-03.md#9-device-compatibility)). | Signs a flat, readable EIP-712 struct for each role (for example `GlauxSpendVote` or `GlauxConfigVote`) with domain name `"Glaux"`, version `"1"`, verifying contract equal to the account address, and no `chainId` in the domain, so one signed key change remains valid on every network ([Specification §5.2](spec/spec-part-02.md#52-key-types), [client guidance](client-guidance.md#readable-typed-data-for-key-type-4)). |

Compatibility of specific wallet products, passkey managers, FIDO2 authenticators, and hardware wallets is not yet verified ([Specification §9](spec/spec-part-03.md#9-device-compatibility), [docs/keys-and-signatures.md](keys-and-signatures.md)). Future post-quantum signature schemes are accommodated after MIGRA through an optional post-quantum module, rather than by expanding the classical type list ([Specification §6.5](spec/spec-part-02.md#65-spending-after-migra)).

### Possession proofs and per-slot vote binding

No key enters an account without proving on chain that it can sign ([Specification §5.8](spec/spec-part-02.md#58-atomic-creation-with-full-proofs), [Specification §7.4](spec/spec-part-03.md#74-key-replacement-and-deferred-delivery)). At creation, every classical slot signs a creation proof bound to the full creation commitment, its slot index, and its slot hash, and every registered post-quantum fingerprint signs its own creation proof ([Specification §5.7](spec/spec-part-02.md#57-signature-domains), [Specification §5.8](spec/spec-part-02.md#58-atomic-creation-with-full-proofs)). When replacing or adding a classical key, two current keys authorize the change and the incoming key signs the base configuration digest as its possession proof without counting toward the two-key quorum ([Specification §7.4](spec/spec-part-03.md#74-key-replacement-and-deferred-delivery)).

To separate the messages signed by each voter and distinguish current votes from incoming-key proofs, each current classical signer signs a slot-bound vote (`GlauxVote`) committing to the base operation digest, the account address, the voter's slot index, and the voter's authenticated pre-state slot hash; a `kind = 4` signer instead signs the readable struct for its role (for example `GlauxSpendVote`), which carries the same operation fields plus `voterIndex` and `voterSlotHash` ([Specification §5.7](spec/spec-part-02.md#57-signature-domains)). Possession proofs and slot-bound votes do not by themselves establish general signature independence when keys are correlated or supplied by a third party; that assurance question remains open ([Specification §10.2](spec/spec-part-04.md#102-guarantees), [Specification §10.4](spec/spec-part-04.md#104-limits-and-qualification-gates)).

### Configuration commitment, state word, and batch execution

Rather than storing public keys in contract storage, an account stores a single 32-byte state word (`STATE_SLOT`) and a separate 256-bit post-quantum root (`PQ_ROOT_SLOT`), plus a publication-tracking slot (`PUBLISHED_SLOT`) and, once a module is committed at native birth or installed by `OP_SET_MODULE`, MIGRA, or `pqSetModule`, or once a core upgrade is enabled, the module record (`MODULE_SLOT`, `MODULE_HASH_SLOT`, `INIT_POLICY_SLOT`) and scheme slots ([Specification §5.3](spec/spec-part-02.md#53-configuration-commitment), [Specification §5.4](spec/spec-part-02.md#54-state-word)).

Each classical slot is hashed with its type (`slotHash`). The four post-quantum fingerprints and a 32-bit post-quantum epoch form `pqRoot`, which is hashed with a 32-byte `salt` into an opaque 32-byte value `X`. The configuration commitment `c` hashes the slot count `n`, all `slotHash` values, and `X` under distinct domain tags ([Specification §5.3](spec/spec-part-02.md#53-configuration-commitment)). The state word packs a 40-bit spend nonce (up to `2^40 - 1` spends), a 16-bit classical change counter (up to 65,535 changes), control flags (`MODE_PQ`, `LOCK`, `ROTATED`, `UPGRADED`, `ANCHORED`), and the high 192 bits of `c` ([Specification §5.4](spec/spec-part-02.md#54-state-word)). A hybrid birth sets `ANCHORED | ROTATED` with those 192 bits. A native `n = 0` birth sets `ANCHORED | MODE_PQ` with `ROTATED` clear and `commitmentHigh == 0`; its `c` hashes a zero slot count, the initial module triple, and `X`, and serves only the address check ([Specification §5.8](spec/spec-part-02.md#58-atomic-creation-with-full-proofs)). All counters check for overflow before any increment ([Specification §5.4](spec/spec-part-02.md#54-state-word)).

On every classical spend, the transaction supplies a hash opening revealing the two signing keys and the hashes of the remaining slots plus opaque `X`; the account verifies the opening against the 192-bit commitment in `STATE_SLOT` without reading `PQ_ROOT_SLOT`, keeping ordinary spending to a single storage word ([Specification §5.3](spec/spec-part-02.md#53-configuration-commitment), [Specification §5.5](spec/spec-part-02.md#55-write-invariants), [Specification §7.1](spec/spec-part-03.md#71-native-spending)). Every operation that touches post-quantum state compares `pqRoot` against the full 256-bit `PQ_ROOT_SLOT`, so a collision on the truncated 192-bit classical commitment cannot replace an established reserve ([Specification §5.3](spec/spec-part-02.md#53-configuration-commitment), [Specification §6.7](spec/spec-part-02.md#67-consequences-of-broken-curves)).

A native spend executes an ordered batch of up to 255 plain `CALL`s (never `DELEGATECALL`), protected by a re-entry lock, over a digest binding `chainId`, account, nonce, non-zero expiry, and every call ([Specification §5.6](spec/spec-part-02.md#56-compact-calldata-format), [Specification §5.7](spec/spec-part-02.md#57-signature-domains), [Specification §7.1](spec/spec-part-03.md#71-native-spending)). Each call carries a signed positive minimum call gas (`minCallGas`); before executing the call, the account checks that remaining gas after EVM forwarding rules and a fixed overhead bound covers that budget, reverting the entire spend atomically if not ([Specification §7.1](spec/spec-part-03.md#71-native-spending)). Any failing inner call reverts the whole spend ([Specification §7.1](spec/spec-part-03.md#71-native-spending)). The submitter fronts the network's native gas fee and can be reimbursed in that network's native currency through an ordinary call inside the signed batch, with no dedicated refund mechanism ([Specification §7.1](spec/spec-part-03.md#71-native-spending)).

Receiving is always possible, including before account creation on a network ([Specification §5.9](spec/spec-part-02.md#59-receiving-assets)). The [clone’s receive path](#receiving-and-spending) handles empty calldata. ERC-721 and ERC-1155 receive hooks return their magic values without reading `LOCK` or writing storage, and `tokensReceived` is present as a pure hook without ERC-1820 registration ([Specification §5.9](spec/spec-part-02.md#59-receiving-assets)). Funds sent before creation can become inaccessible if the required creation proofs can no longer be produced ([Specification §10.4](spec/spec-part-04.md#104-limits-and-qualification-gates)).

---

## Core safety and engineering guarantees

### Receiving and spending

**Older contracts can still send you ETH.** [`GlauxCommit.cloneInitCode`](../src/lib/GlauxCommit.sol) builds a 52-byte runtime that jumps straight to `STOP` on empty calldata. Skipping a cold `DELEGATECALL` keeps receipt within the 2,300-gas stipend of `send()` and `transfer()`.

**Daily classical payments skip the post-quantum reserve.** [`GlauxAccount._spend`](../src/GlauxAccount.sol) checks the opening against the 192-bit commitment packed with the nonces and flags in `STATE_SLOT`. That single slot suffices for authorization. The spend skips `GlauxCold`, `GlauxChecks` and `PQ_ROOT_SLOT` entirely. [Commitment checks](../src/lib/GlauxCommit.sol)

**A relayer cannot quietly cut the gas you signed for.** For each call, [`_runCalls`](../src/GlauxAccount.sol) requires the overhead allowance plus `m + floor((m - 1) / 63)`, the exact EIP-150 forwarding threshold for `m = minCallGas`. It reverts below that threshold and passes exactly `m` to `CALL`, limiting the recipient to that budget plus the 2,300-gas stipend for nonzero value.

**A classical ERC-4337 batch cannot continue under new authority.** The account sets `STOP_ON_MODE_CHANGE` in bit 255 of its internal call cursor. Before each subsequent call, it checks for `MODE_PQ` or `UPGRADED`. If an earlier call triggered `MIGRA` or a core upgrade, the entire execution reverts. [Batch execution](../src/GlauxAccount.sol)

### Keys and signature checks

**One key cannot occupy two seats by changing formats.** Each new core key must sign a proof of possession at creation or enrollment. At birth, [`GlauxAccount`](../src/GlauxAccount.sol) compares the revealed keys with [`GlauxCodec.sameKey`](../src/lib/GlauxCodec.sol). On `ADD` and `REPLACE`, [`GlauxChecks._twinHash`](../src/GlauxChecks.sol) checks the incoming key against every other seat under both encodings. The same P-256 point (`P256_RAW` and `P256_WEBAUTHN`) or secp256k1 address (`SECP256K1_RAW` and `SECP256K1_EIP712`) cannot turn a 2-of-3 quorum into 1-of-3.

**P-256 keys work even on networks without the precompile.** [`GlauxVerify`](../src/lib/GlauxVerify.sol) accepts an exact 32-byte `1` from `0x100` on the submitted signature. Otherwise it tries a known valid vector and, if accepted, flips one digest bit and tries again. Only acceptance followed by rejection makes the original rejection final. A failed positive probe or a stub accepting both probes sends the signature to the pinned software verifier. A backend that always returns `1` on the original call bypasses the probe, so network qualification still matters. Both curves reject a final digest of zero or the curve order `N`. WebAuthn also requires user presence (`UP`) and verification (`UV`).

**A module cannot write storage while checking an ERC-1271 signature.** Even if the caller uses `CALL`, [`GlauxAccount._relaySignature`](../src/GlauxAccount.sol) uses `STATICCALL` to reach [`GlauxChecks.relaySignature`](../src/GlauxChecks.sol). The relay appends the original `msg.sender` as a 20-byte suffix and calls the account back with `STATICCALL`. Only the pinned relay can enter this module path directly, and the EVM carries the read-only restriction through the delegated call.

### Recovery and verification

**A key change must match the bytes the holder signed.** [`GlauxCold`](../src/GlauxCold.sol) checks the fields returned by [`GlauxChecks`](../src/GlauxChecks.sol) against calldata before writing storage or emitting events. For a classical replacement it reads the operation, slot and salt, derives the incoming key hash, next nonce, commitment and exact bytes consumed, and reverts on any mismatch.

**Long histories reuse the same working memory.** [`GlauxCold._updateBlocks`](../src/GlauxCold.sol) keeps the staged state, root and cursor outside the loop and restores the free-memory pointer after each rotation. This gives `O(1)` scratch memory and [linear gas growth](../test/gas/MemoryLinearityGate.t.sol) for like-sized updates.

The [local Osaka measurements](replay-cost-curve.md) used an already initialized `v0.4.0` account with the P-256 precompile. A single transaction with 100 mixed raw P-256 and WebAuthn rotations plus a spend fit under the EIP-7825 cap of 16,777,216 gas. A history of 255 exceeded the cap in one transaction and completed in four chunks of 64, 64, 64 and 63.

**You can verify the address and every birth proof independently of the wallet.** [`verify_address.py`](../scripts/tools/verify_address.py) implements Pure FIPS 205 `SLH-DSA-SHA2-128s`, Keccak-256, P-256 and secp256k1 verification with the Python standard library alone. Run `python3 -I -S scripts/tools/verify_address.py --proofs all` with the [independent deployment and key expectations](client-guidance.md#14-verify-counterfactual-addresses-and-all-birth-proofs-offline-before-funding). The certificate covers creation. Check subsequent changes separately.

### Modules, upgrades and spending limits

**A broken module cannot veto its removal or rewrite core ownership.** Before each module `DELEGATECALL`, [`GlauxState.admissible`](../src/lib/GlauxState.sol) requires nonempty code with the pinned `codehash` and rejects EIP-7702 targets starting with `0xef0100`. [`GlauxAccount`](../src/GlauxAccount.sol) snapshots eight slots covering state, module and scheme records and their hashes, PQ root, publication and initial policy. On return, `_moduleFrameFault` reverts changes outside the permitted transitions. The holder can revoke the module in `O(1)` by advancing its epoch without calling `onUninstall`. Inside the [ERC-7579 adapter](../src/modules/Glaux7579Adapter.sol), `forceUninstallModule` also skips that callback. An active module can still move assets until revocation reaches that network.

**Replacing the core requires two current PQ keys.** For `SEL_UPGRADE` activation, [`GlauxChecks`](../src/GlauxChecks.sol) verifies the pair against the reserve. [`GlauxCold`](../src/GlauxCold.sol) checks the epoch, expiry and runtime hash and blocks loops through the account, its implementation, the cold and checks contracts or another matching 52-byte clone. [`GlauxAccount._finishUpgrade`](../src/GlauxAccount.sol) requires a static layout probe to return `CORE_LAYOUT` before switching targets.

**Revoking an allowance cannot instantly refill a spending cap.** Both opt-in policy modules require zero outstanding allowance and no active reservation before a new ERC-20 approval. They reserve the amount against the asset and counterparty caps until explicit revocation, then charge it for another 24 hours. Separate emergency fee rings keep cancellation capacity independent of ordinary spending. Freezes bypass both rings.

- [`GlauxClassicalPolicyModule`](../src/modules/GlauxClassicalPolicyModule.sol) uses the validity interval `[validAfter, validUntil]` for ERC-7562-compatible fee accounting during validation. It tests existing entries at the start and stamps new fees at the end, avoiding a clock read.
- [`GlauxPqPolicyModule`](../src/modules/GlauxPqPolicyModule.sol) uses block time for its rings and reads its immutable rule table with `EXTCODECOPY` from bytecode after a leading `STOP`, following the SSTORE2 pattern.

---

## Multi-network behaviour

### Same address and atomic creation

An account's address is `CREATE2(proxy, c, initHash)`, where `c` is the creation configuration commitment computed with a zero salt ([Specification §5.1](spec/spec-part-02.md#51-components-and-addresses), [Specification §5.3](spec/spec-part-02.md#53-configuration-commitment)). For a given deployment, the same initial configuration produces the same address on every eligible EVM network. A hybrid birth commits the ordered classical slots and reserve fingerprints. A native birth commits the reserve fingerprints and initial module triple ([Specification §5.3](spec/spec-part-02.md#53-configuration-commitment), [Specification §5.8](spec/spec-part-02.md#58-atomic-creation-with-full-proofs)).

There is no root key or deployer key. On the native path, `GlauxEntry` deploys the clone if absent, invokes `initialize` to verify the full commitment against the address, distinctness of all key material, and every classical and post-quantum creation proof, and then forwards the first outgoing operation atomically in one transaction ([Specification §5.8](spec/spec-part-02.md#58-atomic-creation-with-full-proofs)). If any check or the forwarded call reverts, nothing persists ([Specification §5.8](spec/spec-part-02.md#58-atomic-creation-with-full-proofs)). Anyone can deploy a clone early or deliver valid creation proofs without gaining authority, because initialization accepts only the configuration committed by the address ([Specification §5.8](spec/spec-part-02.md#58-atomic-creation-with-full-proofs), [Specification §10.1](spec/spec-part-04.md#101-assets-and-adversaries)). Because creation proofs carry neither `chainId` nor expiry, the creation payload recorded on one network can be read from that transaction and reused to create the account on another network years later, even after the original classical keys were rotated ([Specification §5.7](spec/spec-part-02.md#57-signature-domains), [Specification §7.9](spec/spec-part-03.md#79-recovery)).

### Signed-once key changes and lazy delivery

Classical configuration changes (`REPLACE`, `ADD`, `REMOVE`, and conservative reserve additions) carry neither `chainId` nor expiry ([Specification §5.7](spec/spec-part-02.md#57-signature-domains)). A change is signed once, binds the account, the next change counter (`updateNonce`), the operation, the target slot, the subject, and a fresh `newSalt`, and is valid on every network in strict counter order ([Specification §5.7](spec/spec-part-02.md#57-signature-domains), [Specification §7.4](spec/spec-part-03.md#74-key-replacement-and-deferred-delivery)).

Networks do not need to be updated immediately. When the holder later acts on a lagging network, a combined operation (`SEL_UPDATE_SPEND`) applies the pending signed changes in counter order and executes the spend against the resulting configuration in a single atomic transaction ([Specification §7.4](spec/spec-part-03.md#74-key-replacement-and-deferred-delivery)). Immediate delivery via `config` (and `pqCert` for post-quantum certificates) is equally supported, making delivery timing a client policy choice rather than a contract constraint. Anyone holding the signed blocks can deliver them without being able to alter or reorder them ([Specification §10.1](spec/spec-part-04.md#101-assets-and-adversaries)).

**Trade-offs of lazy delivery.** Until a key change reaches a network, the previous keys remain valid there: one stolen old key still cannot act alone, but two compromised old keys can spend on any lagging network ([Specification §10.4](spec/spec-part-04.md#104-limits-and-qualification-gates)). Signing two conflicting changes for the same `updateNonce` (equivocation) forks the account across networks ([Specification §10.4](spec/spec-part-04.md#104-limits-and-qualification-gates)).

### Recovery from the chain without a project server

Use the retained account address or derive it from the saved `BirthSegment`. `Configured`, `KeyChanged` and `PqChanged` have no indexed fields. `Discover(bytes32 indexed slotHash)` is emitted for each slot at creation and for each incoming key of `REPLACE` and `ADD`, so a holder who still controls a classical key can look up candidate accounts by slot hash. Any contract can emit a spoofed `Discover`, and any installed module (`moduleEpoch > 0`: after `MIGRA`, or before it once `OP_SET_MODULE` has installed one while `MODE_PQ` is clear) can emit one from the account address, so every emitter is only a candidate. Following [Specification §7.9](spec/spec-part-03.md#79-recovery), a client fixes one block `B` and accepts a candidate only if, at `B`, its code equals the canonical 52-byte clone runtime, its state word has `ANCHORED` set and `MODE_PQ` clear, and the slot hash holds a seat in the active configuration rebuilt from the signed birth and update calldata of the account's transactions and checked against the stored commitment. Logs never authenticate a seat on their own. This rejects spoofed emitters, post-`MIGRA` module logs, and keys that were later replaced or removed ([client guidance](client-guidance.md#12-verify-discover-candidates-before-trusting-them)). Without the address, the `BirthSegment`, or a usable classical key, finding candidates from chain history requires a full-chain `topic0` scan. Verify the emitting clone and match its configuration to the known keys before using it. A native `n = 0` account emits no `Discover`, so keep its address or `BirthSegment`.

With any two usable keys in a network's active configuration, the holder replaces lost keys and delivers the signed change wherever needed; gas is required on each network where recovery executes ([Specification §7.9](spec/spec-part-03.md#79-recovery)). Recovery does not depend on the history of any wallet app or on a project server ([Specification §7.9](spec/spec-part-03.md#79-recovery)). A hybrid `initialize` emits `Configured` with the initial slot hashes, post-quantum epoch, fingerprints, and zero salt, followed by one `Discover` per classical slot. A native `n = 0` `initialize` emits `Configured` with `n = 0` and zero slot hashes, followed by `Migrated` with the initial module triple; `KeyChanged` and `PqChanged` record subsequent transitions, and each `REPLACE` or `ADD` also emits `Discover` for its incoming key; and a permissionless `publishConfig` operation lets any caller publish a `Configured` event once per `(updateNonce, pqEpoch)` state on each copy ([Specification §5.4](spec/spec-part-02.md#54-state-word), [Specification §7.9](spec/spec-part-03.md#79-recovery)). Signed update blocks live in the calldata of the transactions that applied them and can be replayed on lagging networks ([Specification §7.9](spec/spec-part-03.md#79-recovery)). After MIGRA, and from creation on a native `n = 0` account, clients reconstruct the current post-quantum reserve from `Configured` and `PqChanged` events bound to signed calldata and verify the hash against `pqRoot()` ([Specification §7.9](spec/spec-part-03.md#79-recovery)). Recovery still requires available on-chain history or saved public artifacts; authorizations that were never published cannot be rebuilt from chain data ([Specification §7.9](spec/spec-part-03.md#79-recovery), [Specification §10.4](spec/spec-part-04.md#104-limits-and-qualification-gates)).

### Network support

The contracts use network-independent constructor code ([Specification §5.1](spec/spec-part-02.md#51-components-and-addresses)). Account creation is planned on Ethereum, Base, and Arbitrum; the final set of supported networks depends on deployment and support. The frozen core is live on [four Tier 1 testnets](multichain.md#live-tier-1-testnets-v060-pre-canonical-candidate-canonical-false). Full release qualification remains open.

---

## Post-quantum design and opt-in modularity

glaux supports two complementary post-quantum lifecycles on the same deterministic architecture:

1. **Hybrid birth + `MIGRA` (post-quantum reserve at creation).** Fingerprints of `SLH-DSA-SHA2-128s` keys (FIPS 205) commit into the account address at creation while everyday spending uses low-cost classical curves. Two usable reserve keys let the holder switch any network copy to post-quantum-only mode via `MIGRA` with no server and no change of address ([Specification §6.1](spec/spec-part-02.md#61-reserve-at-creation), [§6.4](spec/spec-part-02.md#64-migra)). Until `MIGRA` lands on a given network, hybrid spending still uses classical signatures and whoever breaks them first can spend ([Specification §6.7](spec/spec-part-02.md#67-consequences-of-broken-curves), [§10.4](spec/spec-part-04.md#104-limits-and-qualification-gates)).
2. **Native PQ-only birth (`n = 0`).** The account initializes directly in `MODE_PQ` with zero classical keys and two to four `SLH-DSA-SHA2-128s` fingerprints. The core provides built-in two-key SLH-DSA spending (`pqSpend`) from block 0. An initial daily module commitment is optional. Formal QROM analysis remains open. [Specification §5.8](spec/spec-part-02.md#58-atomic-creation-with-full-proofs), [§6.5](spec/spec-part-02.md#65-spending-after-migra)

### Fingerprints and the independent reserve

The post-quantum reserve has four positions, independent of whether the account has three or four classical slots, plus a 32-bit epoch that increments on every reserve change so a post-quantum root never repeats ([Specification §5.3](spec/spec-part-02.md#53-configuration-commitment), [Specification §6.2](spec/spec-part-02.md#62-reserve-vector-and-epoch)). Each fingerprint is `keccak256(pk)` for a Pure SLH-DSA-SHA2-128s public key (empty context, signing the exact 32-byte digest with no external prehash) ([Specification §5.3](spec/spec-part-02.md#53-configuration-commitment), [Specification §6.1](spec/spec-part-02.md#61-reserve-at-creation)). Draft parameter sets and ML-DSA are excluded from the reserve ([Specification §6.1](spec/spec-part-02.md#61-reserve-at-creation)). Every fingerprint installed at creation, through an addition, or through a certificate must produce a valid on-chain SLH-DSA possession signature ([Specification §5.8](spec/spec-part-02.md#58-atomic-creation-with-full-proofs), [Specification §6.2](spec/spec-part-02.md#62-reserve-vector-and-epoch), [Specification §7.7](spec/spec-part-03.md#77-post-quantum-certificate-and-conservative-addition)).

Post-quantum authority requires at least two distinct fingerprints; three or more tolerate the loss of one post-quantum key ([Specification §6.1](spec/spec-part-02.md#61-reserve-at-creation), [Specification §6.2](spec/spec-part-02.md#62-reserve-vector-and-epoch)). Accounts with zero or one fingerprint are allowed for hardware that cannot hold SLH-DSA keys, with reduced protection and no post-quantum authority ([Specification §6.1](spec/spec-part-02.md#61-reserve-at-creation)). While a reserve holds fewer than two fingerprints, two current classical keys may add fingerprints only into empty positions (`INIT_RESERVE`), with a possession proof from each added key; nothing can be removed, replaced, or moved ([Specification §6.2](spec/spec-part-02.md#62-reserve-vector-and-epoch), [Specification §7.4](spec/spec-part-03.md#74-key-replacement-and-deferred-delivery)). Once the reserve has two or more fingerprints, classical keys can never alter it: only a post-quantum certificate signed by two current post-quantum keys can rotate the reserve, and no certificate may reduce it below two fingerprints ([Specification §6.2](spec/spec-part-02.md#62-reserve-vector-and-epoch), [Specification §6.3](spec/spec-part-02.md#63-deferred-post-quantum-certificate), [Specification §7.7](spec/spec-part-03.md#77-post-quantum-certificate-and-conservative-addition)).

Certificates carry neither `chainId` nor expiry and can be stored off the signing device for deferred delivery, typically chained immediately before MIGRA ([Specification §6.3](spec/spec-part-02.md#63-deferred-post-quantum-certificate)). Several declared limits apply: losing one key in a two-fingerprint reserve permanently loses post-quantum authority; with fewer than two fingerprints, two stolen classical keys can add their own fingerprints or block the quorum; replacing a device that held the sole fingerprint requires adding at least two available fingerprints in one step rather than one; and an undelivered certificate exists only off chain ([Specification §7.5](spec/spec-part-03.md#75-device-replacement), [Specification §10.4](spec/spec-part-04.md#104-limits-and-qualification-gates)).

### MIGRA and post-migration spending

The holder decides when to run MIGRA and signs it with two current post-quantum keys from any client, with no server, no external signal, and no automatic alarm ([Specification §6.4](spec/spec-part-02.md#64-migra)). MIGRA optionally applies up to four pending certificates in order, verifies the two SLH-DSA signatures directly against `PQ_ROOT_SLOT` (without opening the classical commitment, so intervening classical key rotations cannot invalidate it), sets `MODE_PQ`, and optionally records a post-quantum module, its expected code hash, and its initialization policy hash ([Specification §6.4](spec/spec-part-02.md#64-migra), [Specification §7.8](spec/spec-part-03.md#78-migra-spending-and-module-replacement)). MIGRA uses neither `ecrecover` nor the P-256 precompile, so it keeps working even if a network disables classical signature precompiles ([Specification §6.4](spec/spec-part-02.md#64-migra)). Because MIGRA has no `chainId`, anyone holding the signed payload can deliver it on any network, including networks where the holder has no gas ([Specification §6.4](spec/spec-part-02.md#64-migra)).

Once MIGRA executes on a network, the account keeps its address and assets, and every classical operation—including classical spending, classical key changes, and classical ERC-4337 and ERC-1271 verification—is refused on that network; ERC-4337 and ERC-1271 then answer only through an admissible post-quantum module and otherwise fail ([Specification §6.4](spec/spec-part-02.md#64-migra), [Specification §6.5](spec/spec-part-02.md#65-spending-after-migra)). Two spending paths exist after MIGRA ([Specification §6.5](spec/spec-part-02.md#65-spending-after-migra)):

- **Built-in post-quantum spend.** Available as a fallback while `UPGRADED` is clear, authorized by two SLH-DSA signatures over a digest that binds `pqRoot`, `chainId`, the shared spend nonce, expiry, and the call batch ([Specification §5.7](spec/spec-part-02.md#57-signature-domains), [Specification §6.5](spec/spec-part-02.md#65-spending-after-migra), [Specification §7.8](spec/spec-part-03.md#78-migra-spending-and-module-replacement)). After `SEL_UPGRADE` sets `UPGRADED`, the replacement core supplies the spending path. If the replacement is inadmissible, the frozen dispatcher reverts with `NoModule()`.
- **Optional post-quantum module.** In `MODE_PQ`, installed, replaced, or removed only by two post-quantum keys (MIGRA, `pqSetModule`, or native PQ birth, ordered by a monotonic module epoch without `chainId`); before MIGRA a hybrid account can also install one with two classical votes (`OP_SET_MODULE`) to adopt a cheaper everyday post-quantum scheme when one becomes practical ([Specification §6.5](spec/spec-part-02.md#65-spending-after-migra), [Specification §7.8](spec/spec-part-03.md#78-migra-spending-and-module-replacement)). The core forwards non-empty unknown calldata at any call value to the module via `DELEGATECALL` when the account is anchored, either `LOCK` is clear or the caller is the account itself, code exists at the module address, its `EXTCODEHASH` matches the stored hash, and its code does not start with the EIP-7702 delegation designator prefix `0xef0100`; on return, the core checks that protected state bits were not corrupted and that the eight guarded slots stayed within the bounded transitions of the specification ([Specification §5.10](spec/spec-part-02.md#510-dispatch-and-standard-interfaces), [Specification §6.5](spec/spec-part-02.md#65-spending-after-migra)). A module runs with full access to account storage, so only audited, qualified modules should ever be installed ([Specification §6.5](spec/spec-part-02.md#65-spending-after-migra), [Specification §10.4](spec/spec-part-04.md#104-limits-and-qualification-gates)). No everyday post-quantum module is qualified today ([docs/post-quantum.md](post-quantum.md)).

### Opt-in ERC-7579 modularity (`Glaux7579Adapter`)

By default, ERC-7579 modularity is **OFF**: a glaux account executes zero third-party `DELEGATECALL`s and enforces only its immutable core rules.

The candidate includes the external singleton `Glaux7579Adapter` for holders who opt into programmable policies. The adapter requires separate qualification.

- **Activation.** A holder can enable the adapter through `OP_SET_MODULE = 5` with two classical votes, delivered only through standalone `config` (an `updateAndSpend` block with this operation reverts with `BadEncoding`), or with post-quantum authorization through `MIGRA`, `SEL_PQ_MODULE`, or the `n = 0` birth commitment. The core pins the module by exact `EXTCODEHASH` and rejects EIP-7702 delegation designators (`0xef0100`).
- **ERC-7579 interfaces.** The adapter manages validators, executors, and hooks for spending limits, timelocks, or role-based execution. Compatibility with specific third-party ERC-7579 modules is not yet verified.
- **Aggregated validation (`1.1.0`).** Since `v0.8.0`, the adapter accepts a validator’s ERC-4337 aggregator address only if the account has authorized that aggregator with `setAggregator` (`isAggregatorAuthorized`). [Daily aggregation](pq-daily-aggregation.md#frozen-forwarding-path)
- **Module containment.** The base core checks eight protected slots when a delegated module returns. `_moduleFrameFault` reverts any changes outside the permitted transitions. The guard preserves core ownership and the quorum’s native spending, recovery, and revocation paths. An active delegated module can move funds until the holder’s revocation or epoch rotation takes effect on that network. [Specification §5.10](spec/spec-part-02.md#510-dispatch-and-standard-interfaces)
- **Removing a submodule.** The adapter's `uninstallModule` calls `onUninstall`. Its `forceUninstallModule` skips that callback. [Adapter implementation](../src/modules/Glaux7579Adapter.sol)
- **Core revocation.** The holder's `O(1)` kill-switch works independently of either adapter operation. A quorum-signed epoch rotation or module revocation cuts off module authority on each network where it is delivered. Lagging networks keep the old module until delivery. A fresh `initPolicyHash` for the new activation orphans adapter state pre-written for a future epoch. On a copy whose core has been replaced (`UPGRADED`), the replacement core preserves `INIT_POLICY_SLOT`, so only the epoch rotation applies there.

### Core upgrade channel

The frozen `v0.6.0` core accepts `SEL_UPGRADE` before or after `MIGRA` and on native post-quantum accounts. Two distinct current `SLH-DSA` reserve keys (`m >= 2`) must authorize each replacement at the same account address. The signed authorization binds the destination, exact runtime hash, increasing epoch, expiry, full PQ root, and account. The destination must return the expected layout sentinel, and each upgrade replaces the previous target. Public deployment and module qualification remain pending ([Specification §8](spec/spec-part-03.md#8-code-upgrades)).

---

## Integration ports

### ERC-4337

glaux implements ERC-4337 through EntryPoint v0.7 at the fixed address `0x0000000071727De22E5E9d8BAf0edAc6f37da032` ([Specification §7.2](spec/spec-part-03.md#72-erc-4337-spending)). The native classical route requires two classical signatures over a digest binding `userOpHash` and a non-zero expiry. EntryPoint enforces the expiry, and execution checks the per-call gas budget. Native `n = 0` PQ-only accounts use two distinct `SLH-DSA` keys for native spending. An opt-in ERC-7579 validator can authorize user operations under its installed policy. On ABI-decodable inputs, bad compact spend data returns validation failure (`1`). At the prefund step, if the account is anchored and EntryPoint requests a nonzero top-up, `validateUserOp` attempts to send that amount from the account's native balance to EntryPoint and ignores the call result ([Specification §5.7](spec/spec-part-02.md#57-signature-domains), [Specification §7.2](spec/spec-part-03.md#72-erc-4337-spending)). Built-in classical execution (`glaux.execute4337WithCallGas`) rechecks `expectedConfig` and `expectedUpdateNonce`—both covered by `userOpHash`—before running any call, so a key change earlier in the same bundle immediately invalidates later user operations validated under old keys ([Specification §7.2](spec/spec-part-03.md#72-erc-4337-spending)). If networks abandon EntryPoint v0.7, the native path remains available ([Specification §7.2](spec/spec-part-03.md#72-erc-4337-spending)).

Four declared limits apply to ERC-4337:

- **No post-quantum creation via ERC-4337.** ERC-7562 mempool rules cap user operation size at 8,192 bytes and verification gas at 500,000 gas [S17]. The encoded `PqPair` alone is 15,778 bytes (two 7,856-byte SLH-DSA signatures plus two 32-byte public keys and two 1-byte seat indices), and verifying even one SLH-DSA signature exceeds the verification gas limit, so accounts with post-quantum fingerprints must be created on the native path through `GlauxEntry` ([Specification §5.8](spec/spec-part-02.md#58-atomic-creation-with-full-proofs), [Specification §7.2](spec/spec-part-03.md#72-erc-4337-spending)).
- **Bundler acceptance of the P-256 precompile is not verified at run time.** From source reading of five open-source bundlers, four refuse a call to the P-256 precompile during validation under default settings, even on networks where the precompile exists, while one accepts it. On 2026-12-14, read-only bundler simulations on three Sepolia networks returned `18/18` gas estimates for counterfactual births against the deployed `v0.4.0` contracts ([PQ/AA matrix](pq-aa-matrix.md#commercial-erc-4337-bundler-simulations)). The probes sent no operations, so funded submission, mempool admission, and on-chain inclusion remain open and runtime acceptance remains unverified. The native path is unaffected.
- **Declared factory deviation.** `GlauxEntry` does not restrict its caller to the EntryPoint's `SenderCreator`, because that check would not stop clone front-running via the deterministic deployment proxy and would break native creation and ERC-6492 simulation ([Specification §5.8](spec/spec-part-02.md#58-atomic-creation-with-full-proofs)).
- **One-time creation griefing.** Someone who deploys or initializes an account copy before a user's `initCode` user operation lands forces that user operation to fail once on that network; the attacker pays gas, authority does not change, and the user recovers by re-signing one ordinary user operation without `initCode` (or on the native path) ([Specification §5.8](spec/spec-part-02.md#58-atomic-creation-with-full-proofs), [Specification §10.4](spec/spec-part-04.md#104-limits-and-qualification-gates)).

### ERC-1271 and ERC-6492

glaux implements ERC-1271 so users can sign in to applications and authorize off-chain messages with the same account that holds funds, checked via a free `eth_call` ([Specification §7.3](spec/spec-part-03.md#73-message-signatures)). The built-in classical check returns `0x1626ba7e` for two valid signatures binding `chainId`, the message hash, and a non-zero expiry. If that check fails, an anchored account can still forward `isValidSignature` to an admissible module through the static relay. In `MODE_PQ` the base account skips the classical check. Without an admissible module the fallback result is `0xffffffff` ([Specification §5.7](spec/spec-part-02.md#57-signature-domains), [Specification §6.5](spec/spec-part-02.md#65-spending-after-migra), [Specification §7.3](spec/spec-part-03.md#73-message-signatures)). Signed messages leave no on-chain nonce trace, so clients must present them as authorizations rather than harmless prompts ([Specification §7.3](spec/spec-part-03.md#73-message-signatures), [Specification §10.5](spec/spec-part-04.md#105-client-and-contract-obligations)).

For accounts that have not yet been deployed on a network, the specification is **designed to be compatible with ERC-6492 verifiers** by simulating full account creation through `GlauxEntry` ([Specification §5.8](spec/spec-part-02.md#58-atomic-creation-with-full-proofs), [Specification §7.3](spec/spec-part-03.md#73-message-signatures)). Local end-to-end tests against `GlauxEntry` (`test/entry/GlauxErc6492E2E.t.sol`) and counterfactual `eth_call` probes against the earlier pre-`v0.4.0` candidate DAG of `2026-12-08` on Arbitrum Sepolia, Base Sepolia, and Ethereum Sepolia pass; external third-party ERC-6492 verifiers on public networks remain unverified, and accounts with post-quantum fingerprints stay outside ERC-6492 ([docs/milestones.md](milestones.md)).

---

## Primitives

The account derives an address from the initial keys, checks possession when a key enters, and accepts a signed key change on each network in order ([Specification §5.1](spec/spec-part-02.md#51-components-and-addresses)–[§5.3](spec/spec-part-02.md#53-configuration-commitment), [§5.8](spec/spec-part-02.md#58-atomic-creation-with-full-proofs), [§7.4](spec/spec-part-03.md#74-key-replacement-and-deferred-delivery)). See the [primitive catalogue](primitives.md#summary) for guarantees and limits and the [prior-art review](primitives.md#prior-art-method-positioning-and-patents) for precedents.

---

## Usage scenarios

The four [custody profiles](client-guidance.md#custody-profiles) assume one holder. Device compatibility, prompt counts and continued WebAuthn access after loss of the original domain remain unverified.

- **Phone with an independent exit (`2-of-4`).** Test both exit signers without the phone, sync account or original app. A classical policy can cap module spending. Anyone controlling both daily keys can still spend through the core.
- **Seedless security-key vault (`2-of-3` or `2-of-4`).** Keep roaming FIDO2 keys in separate locations. Check user presence and verification and inspect the calls behind each challenge. Use `auditPasskeyRpIds` to flag a shared relying party ID (`rpId`). A reserve requires separate `SLH-DSA` keys.
- **Hardware wallets or mixed devices (`2-of-3` or `2-of-4`).** Use distinct seeds for hardware wallets, optionally pairing them with security keys. Test EIP-712 display without a domain `chainId` and independently decode the calls behind `callsHash`.
- **Native post-quantum vault (`n = 0`, `m = 2..4`).** Create through `GlauxEntry` and retain the address or `BirthSegment` because creation emits no `Discover` log. Enroll at least three keys to retain two-key spending after losing one.

### Other uses and limits

- **A wallet integrating glaux.** A wallet developer uses glaux as the account layer, choosing its own supported devices, submitter (relayer, bundler, or user account), and client-side policies (spending limits, biometrics), with ERC-1271 sign-in and optional ERC-4337. *Limits:* the TypeScript client SDK `@glaux-eth/sdk` (`0.12.0`, [TypeScript SDK](sdk.md)) is a library, and a full end-user wallet application remains open; bundler acceptance of P-256 validation is not verified at run time on public networks; clients must implement the [client guidance](client-guidance.md).
- **Long-term holdings.** A holder registers three or more post-quantum fingerprints so the reserve survives losing one post-quantum key, archives creation data and signed updates off the signing devices, and can sign MIGRA once for delivery on every network without changing address or relying on the project. *Limits:* MIGRA is a per-network race with no automatic alarm; no proven quantum resistance is claimed; recovery depends on available on-chain history or saved artifacts ([Specification §6.7](spec/spec-part-02.md#67-consequences-of-broken-curves), [Specification §7.9](spec/spec-part-03.md#79-recovery), [Specification §10.4](spec/spec-part-04.md#104-limits-and-qualification-gates)).
- **Sign-in with the real account.** A user signs a message with two keys to authenticate to a site via a free ERC-1271 `eth_call` (or simulated creation under ERC-6492 before the account exists). *Limits:* signed messages leave no on-chain nonce trace and must be displayed as authorizations; ERC-6492 passes local end-to-end tests and counterfactual `eth_call` probes against the earlier pre-`v0.4.0` candidate DAG of `2026-12-08` on three Sepolia testnets, but external third-party verifiers on public networks remain unverified ([Specification §7.3](spec/spec-part-03.md#73-message-signatures)).
- **Separate-key custody outside the single-holder profile.** While technically any three or four distinct keys can participate, multi-party custody where different people hold separate keys or a third party supplies keys sits outside the analysed single-holder threat model because correlated-key independence remains open ([Specification §10.1](spec/spec-part-04.md#101-assets-and-adversaries), [Specification §10.2](spec/spec-part-04.md#102-guarantees)).

---

## Security model, declared limits, and client safeguards

The threat model assumes one holder controlling all three or four keys, correct EVM execution, canonical deployed contracts, conforming cryptographic backends, and the stated hash and signature assumptions ([Specification §10.1](spec/spec-part-04.md#101-assets-and-adversaries), [Specification §10.2](spec/spec-part-04.md#102-guarantees)). See [docs/threat-model.md](threat-model.md) for the complete analysis.

### Core guarantees

- **Core quorum.** One stolen key cannot authorize a built-in spend or change classical keys. An installed module may grant separate spending authority under its own policy ([Specification §10.1](spec/spec-part-04.md#101-assets-and-adversaries)).
- **Replay and order isolation.** Spends bind `chainId`, account, nonce, expiry, and calls; configuration changes apply only in strict `updateNonce` order ([Specification §10.2](spec/spec-part-04.md#102-guarantees)).
- **Protected post-quantum authority.** Once a reserve holds two or more fingerprints, two compromised classical keys cannot modify it or invalidate a pending MIGRA ([Specification §6.7](spec/spec-part-02.md#67-consequences-of-broken-curves), [Specification §10.1](spec/spec-part-04.md#101-assets-and-adversaries)).
- **No external authority.** Relayers, bundlers, and paymasters cannot forge signatures, alter signed batches, or reorder changes; a hostile RPC cannot cause execution of unsigned actions ([Specification §10.1](spec/spec-part-04.md#101-assets-and-adversaries)).

### Declared limits

- **Two compromised classical keys** can spend and rotate classical keys before MIGRA, and if the reserve has fewer than two fingerprints they can add their own fingerprints or block post-quantum authority ([Specification §10.1](spec/spec-part-04.md#101-assets-and-adversaries), [Specification §10.4](spec/spec-part-04.md#104-limits-and-qualification-gates)).
- **Correlated or third-party keys.** Even with possession proofs and per-slot vote binding, proving general signature independence when keys are correlated or supplied by another party remains an open assurance obligation before audit ([Specification §10.2](spec/spec-part-04.md#102-guarantees), [Specification §10.4](spec/spec-part-04.md#104-limits-and-qualification-gates)).
- **Formal post-quantum proofs.** Formal analysis (including quantum random oracle model proofs and signing-workload bounds) is deferred work on the public roadmap ([Specification §6.1](spec/spec-part-02.md#61-reserve-at-creation), [docs/milestones.md](milestones.md)). Published reports of lattice-signature cryptanalysis and implementation misuse in unrelated protocols do not affect glaux's P-256, secp256k1, SHA-256, Keccak-256, or hash-based SLH-DSA-SHA2-128s choices, and reinforce the need to verify the codec and signature verifiers carefully.
- **Address and commitment bit widths.** Before a copy exists on a network, the binding is the 160-bit `CREATE2` address; after initialization, classical openings match 192 bits of `c`, while post-quantum operations always match the full 256-bit `PQ_ROOT_SLOT` ([Specification §5.3](spec/spec-part-02.md#53-configuration-commitment), [Specification §5.4](spec/spec-part-02.md#54-state-word), [Specification §10.4](spec/spec-part-04.md#104-limits-and-qualification-gates)).
- **Lagging networks, equivocation, and shared `chainId`.** Old keys stay valid on lagging networks until updated; conflicting changes for the same counter or root fork networks; networks that reuse the same `chainId` are not replay-isolated from each other ([Specification §5.7](spec/spec-part-02.md#57-signature-domains), [Specification §10.4](spec/spec-part-04.md#104-limits-and-qualification-gates)).
- **Infrastructure, precompiles, and history.** Submitters can censor or delay within `validUntil`; an RPC can lie about view state; the account trusts each network's P-256 precompile (a precompile that always returns `1` would accept any P-256 signature); pruned RPC logs combined with lost off-chain artifacts can block recovery on future networks ([Specification §10.1](spec/spec-part-04.md#101-assets-and-adversaries), [Specification §10.4](spec/spec-part-04.md#104-limits-and-qualification-gates)).

### Client safeguards

The specification includes client rules—journaling before signing to avoid equivocation, displaying the address only after collecting creation proofs, warning before erasing keys on lagging networks or replacing a single-fingerprint device, storing creation data and certificates off the signing device, verifying nonces from an independent view, never presenting `GlauxAccount` as a deposit address, and sending `publishConfig` on its own ([Specification §10.5](spec/spec-part-04.md#105-client-and-contract-obligations)). These are client guidance only; no on-chain guarantee depends on any particular client ([Specification §1.1](spec/spec-part-01.md#11-intent), [Specification §10.5](spec/spec-part-04.md#105-client-and-contract-obligations), [docs/client-guidance.md](client-guidance.md)).

---

## Positioning and comparison

What can someone with access to one phone sign? Which keys and records remain usable if that phone disappears? The [wallet comparison](comparison.md) applies both questions to common account designs.

### Costs and measurement method

For a payment or swap, compare the total fee for the same result on the same network. The [cost comparison](comparison.md#cost-comparison) gives the single-key baseline and the matched multisig method ([Specification §4.1](spec/spec-part-01.md#41-measurement-method)–[§4.4](spec/spec-part-01.md#44-network-and-release-qualification)).

---

## Release status and planned work

The [README status](../README.md#status) records the current release and its audit status. Release `v0.12.0` uses the frozen `v0.6.0` (`d7dfcb46`) core contract baseline. It adds SDK safeguards and tools for testnet qualification, recovery and interoperability. The opt-in ERC-7579 policy validator and hook, replacement core, [L1 root oracles](l1-l2-keystore-proofs.md) and [relayable vouches](eip7851-migration.md) shipped in `v0.11.0`. The candidate manifest and code-hash pins are marked `canonical: false`. The manifest records the [four Tier 1 testnet deployments](multichain.md#live-tier-1-testnets-v060-pre-canonical-candidate-canonical-false). Full release qualification remains open. [Release history](../CHANGELOG.md#0120---2026-12-18)

See [what `v0.12.0` adds](milestones.md#what-v0120-adds) for the current release scope and [open items after v0.1.0](milestones.md#open-items-after-v010) for network qualification, device support, and external assurance.

Contract sources are released under the MIT licence, with offline-vendored dependencies and two test-only exceptions (NIST ACVP SLH-DSA test vectors and an Unlicense file in the test-only `account-abstraction` dependency); see [docs/licences.md](licences.md). Contributions are accepted through issues and pull requests on [`github.com/glaux-eth/glaux`](https://github.com/glaux-eth/glaux) and are reviewed and merged by the repository owner.

### Where to read next

- [docs/recovery-walkthrough.md](recovery-walkthrough.md) — Step-by-step account lifecycle, independent exit, and untouched-network recovery.
- [docs/evidence.md](evidence.md) — Public verification matrix, CI exclusions, and open empirical questions.
- [docs/concepts.md](concepts.md) — Core concepts and walkthroughs.
- [docs/primitives.md](primitives.md) — Primitive-by-primitive design and prior-art catalogue.
- [docs/keys-and-signatures.md](keys-and-signatures.md) — Key types, verification rules, and signing domains.
- [docs/multichain.md](multichain.md) — Address derivation, lazy delivery, and recovery.
- [docs/post-quantum.md](post-quantum.md) — Reserve governance, certificates, MIGRA, `n = 0` PQ birth, and post-migration spending.
- [docs/threat-model.md](threat-model.md) — Adversaries, guarantees, and declared limits.
- [docs/client-guidance.md](client-guidance.md) — Rules for wallets integrating glaux.
- [Wallet comparison](comparison.md) — Personal wallet signing and recovery models, smart-account designs, EIP-7702 positioning, and fee comparisons.
- [docs/sdk.md](sdk.md) — TypeScript client SDK reference (`@glaux-eth/sdk`).
- [docs/milestones.md](milestones.md) — Public roadmap and open problems.
- [Same-address EOA migration](eip7851-migration.md)
- [L1→L2 keystore proofs](l1-l2-keystore-proofs.md)
- [Daily post-quantum spending and aggregation](pq-daily-aggregation.md)
- [STARK aggregator specification](pq-stark-aggregator-spec.md)
- [ERC-7579 interoperability](erc7579-interop.md)
- [FAQ](faq.md)
- [Glossary](glossary.md)
- [Licences](licences.md)
- [docs/spec/](spec/README.md) — Normative specification (`v0.12.0` candidate, frozen `v0.6.0` core).

---

## Sources

[S17] [ERC-7562 validation rules](https://eips.ethereum.org/EIPS/eip-7562), accessed 2026-12-14. The [comparison sources](comparison.md#sources) document other account designs.
