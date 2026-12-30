# Glossary

Short definitions of the public terms used across the glaux documentation, one term per concept. For full technical context, see [Overview](overview.md), [Concepts](concepts.md), [Primitives](primitives.md) and the [Specification](spec/README.md).

## A

### Account

A glaux smart account: a minimal proxy clone of the shared implementation. A [hybrid account](#hybrid-account) is controlled by three or four classical keys plus an optional post-quantum reserve. A native account ([n = 0](#n--0)) is controlled by two to four post-quantum reserve keys only ([Specification §1.1](spec/spec-part-01.md#11-intent), [Specification §5.1](spec/spec-part-02.md#51-components-and-addresses)).

### Account implementation

The single immutable contract that every account delegates to. It holds no funds of its own and has no owner ([Specification §5.1](spec/spec-part-02.md#51-components-and-addresses)).

## B

### Batch

The ordered list of calls in one spend. All calls succeed or the whole spend reverts ([Specification §5.6](spec/spec-part-02.md#56-compact-calldata-format), [Specification §7.1](spec/spec-part-03.md#71-native-spending)).

### BirthSegment

The complete creation data of an account: the creation opening plus one creation proof per classical slot and per nonzero fingerprint. It carries no chain identifier, so the same segment creates the account on any later network without new signatures. Clients store it outside the signing devices ([Specification §5.8](spec/spec-part-02.md#58-atomic-creation-with-full-proofs), [Specification §7.9](spec/spec-part-03.md#79-recovery)).

### Built-in post-quantum spend

The spend with two SLH-DSA signatures that is available in `MODE_PQ` while `UPGRADED` is clear: after MIGRA on a hybrid account, or from birth on a native `n = 0` account ([Specification §6.5](spec/spec-part-02.md#65-spending-after-migra), [Specification §7.8](spec/spec-part-03.md#78-migra-spending-and-module-replacement)).

## C

### Certificate (post-quantum)

A message signed by two current post-quantum keys that replaces the set of fingerprints. It has no chain identifier and can be delivered later ([Specification §5.7](spec/spec-part-02.md#57-signature-domains), [Specification §6.3](spec/spec-part-02.md#63-deferred-post-quantum-certificate), [Specification §7.7](spec/spec-part-03.md#77-post-quantum-certificate-and-conservative-addition)).

### Chain-agnostic message

A signed message without a chain identifier, valid on every network where the account is in the expected state ([Specification §5.7](spec/spec-part-02.md#57-signature-domains)).

### Change counter

The counter that orders configuration changes on each network ([Specification §5.4](spec/spec-part-02.md#54-state-word), [Specification §7.4](spec/spec-part-03.md#74-key-replacement-and-deferred-delivery)).

### Classical key

A key that signs with an elliptic curve (P-256 or secp256k1) ([Specification §5.2](spec/spec-part-02.md#52-key-types)).

### Clone

The 52-byte EIP-1167 minimal proxy deployed at the account address ([Specification §5.1](spec/spec-part-02.md#51-components-and-addresses), [Specification §5.9](spec/spec-part-02.md#59-receiving-assets)).

### Code hash

The hash of a contract's deployed code, used to check that a contract is exactly the expected one ([Specification §5.1](spec/spec-part-02.md#51-components-and-addresses), [Specification §6.5](spec/spec-part-02.md#65-spending-after-migra)).

### CompactModule v2

An optional external Falcon-512 singleton for day-to-day post-quantum spending through ERC-4337 v0.7, kept in a retired private benchmark archive (`pq-compact-module`, off by default). A holder can commit it at native PQ birth or authorize it through `MIGRA` or `SEL_PQ_MODULE`. See the [architecture overview](overview.md#components).

### Configuration

The set of key slots, the post-quantum reserve and a salt that together define an account ([Specification §5.3](spec/spec-part-02.md#53-configuration-commitment)).

### Configuration change

A signed operation by two current classical keys that replaces, adds or removes a classical key, adds reserve fingerprints while fewer than two exist, or installs a module ([`OP_SET_MODULE`](#op_set_module)) ([Specification §5.6](spec/spec-part-02.md#56-compact-calldata-format), [Specification §6.2](spec/spec-part-02.md#62-reserve-vector-and-epoch), [Specification §7.4](spec/spec-part-03.md#74-key-replacement-and-deferred-delivery)).

### Configuration commitment

A hash of the configuration. It determines the account address and is checked by every classical operation; post-quantum operations in `MODE_PQ` check the post-quantum root instead. A native `n = 0` commitment binds the reserve and the initial module triple, and its state word stores no classical commitment (`commitmentHigh == 0`) ([Specification §5.3](spec/spec-part-02.md#53-configuration-commitment), [Specification §5.4](spec/spec-part-02.md#54-state-word), [Specification §6.2](spec/spec-part-02.md#62-reserve-vector-and-epoch)).

### Creation (of an account)

The first operation of an account on a network: the clone is created and initialized with every creation proof, inside the first outgoing transaction ([Specification §5.8](spec/spec-part-02.md#58-atomic-creation-with-full-proofs)).

### Creation proof

A signature by each key and each fingerprint over the full configuration, required at creation ([Specification §5.7](spec/spec-part-02.md#57-signature-domains), [Specification §5.8](spec/spec-part-02.md#58-atomic-creation-with-full-proofs)).

## D

### Delivery policy

The client chooses when to submit each signed change to each network. Use `config` for one classical change or `updateAndSpend` for 1–255 ordered classical blocks followed by a spend signed for the resulting configuration. Deliver reserve certificates in root order, 1–4 per `pqCert` call or 0–4 at the start of `MIGRA` ([Specification §7.4](spec/spec-part-03.md#74-key-replacement-and-deferred-delivery)).

### Deterministic deployment proxy

A widely used contract that deploys code at addresses that depend only on the code and a salt, the same on every network ([Specification §5.1](spec/spec-part-02.md#51-components-and-addresses)).

### Discover event

The event `Discover(bytes32 indexed slotHash)`, emitted for each active slot at hybrid creation and for each incoming key of `REPLACE` and `ADD`, so a holder can locate candidate accounts from one classical key. A native `n = 0` account never emits it. Any contract can emit a spoofed `Discover`, and any installed module (after MIGRA, or before it once `OP_SET_MODULE` has installed one) can emit one from the account address. Clients therefore trust an emitter only if, at one fixed block `B`, its code is the canonical 52-byte clone runtime, its state word has `ANCHORED` set and both `MODE_PQ` and `UPGRADED` clear, and the slot hash holds a seat in the active configuration rebuilt from the account's signed birth and update calldata (its events serve only as locators); keys that were later replaced or removed are rejected ([Specification §7.9](spec/spec-part-03.md#79-recovery), [Client guidance](client-guidance.md#12-verify-discover-candidates-before-trusting-them)).

## E

### Eligible network

An EVM network whose execution semantics and precompiles can support canonical glaux contracts once published there; contrast with [Qualified network](#qualified-network).

### EIP-712 envelope

The key type (`SECP256K1_EIP712`) whose signer signs a flat, readable EIP-712 struct for each role (`GlauxBirth`, `GlauxConfig`, `GlauxConfigVote`, `GlauxReserveConfigVote`, `GlauxModuleConfigVote`, `GlauxSpendVote`, `GlauxUserOpVote`, `GlauxMessageVote`) under a domain without `chainId`, so that common wallets can display and sign the operation fields; no blind digest wrapper is accepted ([Specification §5.2](spec/spec-part-02.md#52-key-types), [Client guidance](client-guidance.md#readable-typed-data-for-key-type-4)).

### EIP-7702 delegation designator

The 23-byte code `0xef0100 ‖ address` that EIP-7702 places on a delegated account. The `v0.15.0` account never forwards to a module whose code starts with `0xef01`. Client preflight refuses this prefix and EOF magic `0xef00` before signing `OP_SET_MODULE`, MIGRA, or `pqSetModule` ([Specification §5.10](spec/spec-part-02.md#510-dispatch-and-standard-interfaces), [Client guidance](client-guidance.md#11-check-module-code-before-signing-op_set_module-migra-or-pqsetmodule)).

### Entry contract

The stateless contract that creates an account inside its first operation, serves as the ERC-4337 factory and is designed to serve as the factory that ERC-6492 verifiers call (local end-to-end tests and counterfactual `eth_call` probes on four Sepolia testnets pass; external third-party verifiers on public networks remain unverified) ([Specification §5.1](spec/spec-part-02.md#51-components-and-addresses), [Specification §5.8](spec/spec-part-02.md#58-atomic-creation-with-full-proofs), [Specification §7.3](spec/spec-part-03.md#73-message-signatures)).

### EntryPoint

The ERC-4337 contract that validates and executes user operations; glaux uses version 0.7 ([Specification §5.1](spec/spec-part-02.md#51-components-and-addresses), [Specification §7.2](spec/spec-part-03.md#72-erc-4337-spending)).

### Epoch (post-quantum)

A counter that increments at every reserve change, so the same post-quantum root never appears twice ([Specification §5.3](spec/spec-part-02.md#53-configuration-commitment), [Specification §6.2](spec/spec-part-02.md#62-reserve-vector-and-epoch)).

### Equivocation

Two different signed changes for the same counter or root. Different networks can then end up with different configurations ([Specification §10.4](spec/spec-part-04.md#104-limits-and-qualification-gates)).

### ERC-1271

The standard for contract signature checks, used for sign-in with the account ([Specification §7.3](spec/spec-part-03.md#73-message-signatures)).

### ERC-4337

The account-abstraction standard with user operations, bundlers and paymasters ([Specification §7.2](spec/spec-part-03.md#72-erc-4337-spending)).

### ERC-6492

The standard for checking signatures of accounts that do not exist yet ([Specification §7.3](spec/spec-part-03.md#73-message-signatures)).

### Expiry

The time after which a signed spend, user operation or message is no longer valid ([Specification §5.6](spec/spec-part-02.md#56-compact-calldata-format), [Specification §5.7](spec/spec-part-02.md#57-signature-domains)).

## F

### FalconSessionValidator

An opt-in ERC-7579 validator in `src/modules/` for account-scoped Falcon-512 sessions with a sealed destination, expiry and native spend limits. It is installed inside [`Glaux7579Adapter`](#glaux7579adapter), not in the account's module slot. It is off by default and locked with `canonical: false` ([ERC-7579 interoperability](erc7579-interop.md)).

### Fingerprint

The keccak256 hash of an SLH-DSA public key, committed into the account ([Specification §5.3](spec/spec-part-02.md#53-configuration-commitment), [Specification §6.1](spec/spec-part-02.md#61-reserve-at-creation)).

### Fourth key

An optional classical key registered at creation (`n = 4`) or added later to a three-key account (`ADD`) with two current signatures and an incoming possession proof ([Specification §5.8](spec/spec-part-02.md#58-atomic-creation-with-full-proofs), [§7.6](spec/spec-part-03.md#76-fourth-key-addition-and-removal)).

## G

### Glaux7579Adapter

An optional singleton (`1.1.0`, in `src/modules/`) that connects glaux to ERC-7579 validator, executor, and hook interfaces. The account installs it in its module slot and reaches it by `DELEGATECALL`. Its instance namespace binds the account mode, module epoch, and initialization policy hash. See the [adapter specification](spec/spec-part-02.md#sender-aware-adapter-and-bootstrap).

### Glaux7851AccountFactsLens

A reader for migrated EIP-7851 EOAs that report account facts through the trusted vouch module. It returns `NotStated` for upgraded, unanchored or untrusted-module shells.

### Glaux7851Migration

The EIP-7851 migration logic called by the shell in the EOA’s storage. It binds the account to a post-quantum reserve and runs a canary spend before self-delegation.

### Glaux7851Shell and Glaux7851ShellCode

The EIP-7702 bootstrap target and the library that constructs its runtime. The shell finishes with `SETSELFDELEGATE` to an ordinary glaux clone. [Same-address migration](eip7851-migration.md)

### Glaux8151VouchModule

An optional `MODULE_SLOT` module that authorizes call-scoped and relayable EIP-8151 ecRecover vouches. The relay interface is `IRelayableVouches`. Its `isValidSignature` returns `0xffffffff`.

### GlauxArbitrumL1BlockHashPusher

An Ethereum helper that sends a recent L1 block hash through the Arbitrum Inbox.

### GlauxArbitrumL1StateRootOracle

The Arbitrum oracle that authenticates a supplied L1 execution header against the block hash delivered by the aliased L1 pusher. [Finality requirements](l1-l2-keystore-proofs.md#5-what-proves-ethereum-finality)

### GlauxCapabilityFragmentAccount

An experimental, opt-in ERC-4337 v0.7 transfer-only account with a stateful fast signer and a stateless fallback. Two of three guardians can rotate or revoke the class signer. [Local evidence](evidence.md#experimental-capability-fragments)

### GlauxClassicalPolicyModule

An opt-in, pre-`MIGRA` policy for a hybrid account. It limits immediate module spending over 24 hours and delays queued transfers. A freeze leaves core spending available. See [custody profiles](client-guidance.md#custody-profiles).

### GlauxClassicalPolicyValidator

A dual ERC-7579 validator and hook installed inside `Glaux7579Adapter`. The hook enforces freezes for adapter-mediated execution.

### GlauxCoa7579Validator

An opt-in ERC-7579 validator for single-call rotations of enrolled seats. The incumbent quorum signs both the rotation and its UserOperation, and self-funded operations have a per-operation fee cap. [ERC-7579 integration](erc7579-interop.md)

### GlauxCoreReplacementV2

An opt-in `SEL_UPGRADE` target with a pluggable `IPqCoreVerifier`. [Core upgrade channel](post-quantum.md#core-upgrade-channel)

### GlauxDefiSessionValidator

An opt-in ERC-7579 validator and hook for `secp256k1` sessions with allowlisted targets and selectors, a validity window, ETH budgets, and a call cap. The account installs it as both types in the adapter. [DeFi sessions](defi-sessions.md)

### GlauxKeystoreAnchor

An L1 contract that records a chain of [post-quantum checkpoints](l1-l2-keystore-proofs.md) for each enrolled account. Two reserve signatures authorize each change.

### GlauxL1Header

A shared library that checks RLP-encoded L1 execution headers and extracts the state root, block number and timestamp.

### GlauxL2KeystoreAdapter

An L2 mirror of the [L1 anchor](#glauxkeystoreanchor). It verifies account and storage inclusion against the root supplied by `IL1StateRootOracle`. The OP Stack and Arbitrum oracles authenticate an L1 state root through rollup derivation. Wait for the destination L2 block containing the import to reach finality before relying on the checkpoint. [Finality requirements](l1-l2-keystore-proofs.md#5-what-proves-ethereum-finality)

### GlauxOpStackL1StateRootOracle

The OP Stack oracle that authenticates a supplied L1 execution header against the current L1 origin exposed by the `L1Block` predeploy. [Finality requirements](l1-l2-keystore-proofs.md#5-what-proves-ethereum-finality)

### GlauxPqAccountFactsLens

A stateless reader of the core’s post-quantum mode and reserve commitment. `GlauxPqAccountFactsShim` exposes the proposed `IPostQuantumAccount` interface for one account. `GlauxPqAccountFactsAdapter` serves callers through an ERC-7579 fallback handler.

### GlauxPqDailyModule

An opt-in module in `src/modules/` for capped everyday post-quantum spending in `MODE_PQ`. The account installs it in its module slot and reaches it by `DELEGATECALL`. It verifies a daily authorization through a pinned verifier or a compatible one-byte [aggregation route](pq-daily-aggregation.md#aggregate-path) and enforces signed and installed limits. It is off by default and locked with `canonical: false` ([Stateless post-quantum daily authorization](pq-daily-aggregation.md)).

### GlauxPqPolicyModule

An opt-in anti-theft policy module in `src/modules/` for a personal account in `MODE_PQ`, installed in the module slot and reached by `DELEGATECALL`. A pinned verifier authenticates each operation of its operating key, and rolling fee and spending rings cap what it allows. It is off by default and locked with `canonical: false` ([Implemented policies](pq-daily-aggregation.md#implemented-policies)).

### GlauxStagioniEscrow

An opt-in succession escrow for time-locked ETH and ERC-20 tranches. The owner account calls it directly, retains control of its keys, and uses each tranche ID once.

### GlauxStarkDailyValidator

An opt-in ERC-7579 validator that checks the account’s enrolled signer set and threshold before returning the pinned [`StarkBatchAggregator`](#starkbatchaggregator) address.

## H

### Hash opening

The data a transaction supplies to show that it matches the stored configuration commitment ([Specification §5.3](spec/spec-part-02.md#53-configuration-commitment), [Specification §5.6](spec/spec-part-02.md#56-compact-calldata-format)).

### Hybrid account

An account born with three or four classical keys (`n = 3` or `n = 4`) and zero to four post-quantum fingerprints. It spends with classical keys until [MIGRA](#migra) switches a network copy to `MODE_PQ`. Contrast with [n = 0](#n--0) ([Specification §5.3](spec/spec-part-02.md#53-configuration-commitment), [Specification §6.4](spec/spec-part-02.md#64-migra)).

## I

### Independent exit pair

Two distinct classical keys (`C+D`) kept outside the everyday phone and cloud sync domain and usable without relying on the original wallet vendor or a single fragile relying-party domain ([Client guidance](client-guidance.md#optional-independent-exit-profile-and-recovery-descriptor)).

### INIT_POLICY_SLOT

The core-guarded storage slot for the module initialization policy hash. It is written by native birth, `OP_SET_MODULE`, MIGRA, and `pqSetModule`. The adapter checks this commitment when bootstrapping its configuration. See the [module frame guard](spec/spec-part-02.md#module-frame-return-guard).

## K

### Key slot

One of the three or four positions that hold a classical key of a hybrid account; a native `n = 0` account has none ([Specification §5.3](spec/spec-part-02.md#53-configuration-commitment)).

### Key type

The format of a slot's key: raw P-256, WebAuthn P-256, raw secp256k1, or secp256k1 with an EIP-712 envelope ([Specification §5.2](spec/spec-part-02.md#52-key-types)).

## L

### Lagging network

A network where some signed changes have not been delivered yet ([Specification §7.4](spec/spec-part-03.md#74-key-replacement-and-deferred-delivery), [Specification §10.4](spec/spec-part-04.md#104-limits-and-qualification-gates)).

### Lazy delivery

Delivering signed changes to a network only when the account acts there, in order, inside the next spend ([Specification §7.4](spec/spec-part-03.md#74-key-replacement-and-deferred-delivery)).

## M

### MIGRA

The post-quantum migration: a message signed by two post-quantum keys that switches a hybrid account on a network to post-quantum keys only. A native `n = 0` account starts in `MODE_PQ` and never runs it ([Specification §6.4](spec/spec-part-02.md#64-migra), [Specification §7.8](spec/spec-part-03.md#78-migra-spending-and-module-replacement)).

### Minimum call gas

The signed minimum amount of gas each call in a batch must receive ([Specification §5.6](spec/spec-part-02.md#56-compact-calldata-format), [Specification §7.1](spec/spec-part-03.md#71-native-spending)).

### ML-DSA

The lattice-based signature standard of FIPS 204; not accepted in the reserve today ([Specification §6.1](spec/spec-part-02.md#61-reserve-at-creation)).

### MODE_PQ

The state-word flag (bit 56) that switches a copy to post-quantum authority. MIGRA sets it on a hybrid account and native `n = 0` birth sets it at creation. It never clears, and classical keys authorize nothing while it is set ([Specification §5.4](spec/spec-part-02.md#54-state-word)).

### Module (post-quantum)

Optional code that the account reaches by `DELEGATECALL` from its module slot, for example to add a cheaper everyday post-quantum scheme. It is never an EIP-7702 delegation designator. Four routes install it: native `n = 0` birth, two classical keys through [`OP_SET_MODULE`](#op_set_module) while `MODE_PQ` is clear, MIGRA, and `pqSetModule` by two post-quantum keys. The opt-in modules in `src/modules/` are [`Glaux7579Adapter`](#glaux7579adapter), [`GlauxClassicalPolicyModule`](#glauxclassicalpolicymodule), [`GlauxPqDailyModule`](#glauxpqdailymodule), [`GlauxPqPolicyModule`](#glauxpqpolicymodule) and [`Glaux8151VouchModule`](#glaux8151vouchmodule) ([Specification §6.4](spec/spec-part-02.md#64-migra), [Specification §6.5](spec/spec-part-02.md#65-spending-after-migra), [Specification §7.8](spec/spec-part-03.md#78-migra-spending-and-module-replacement)).

### MODULE_SLOT

The core-guarded storage slot that packs the installed module address with its 32-bit module epoch, next to its code-hash slot and `INIT_POLICY_SLOT`. ERC-7579 validators such as [`FalconSessionValidator`](#falconsessionvalidator) and external aggregators such as [`StarkBatchAggregator`](#starkbatchaggregator) do not occupy it ([Specification §5.4](spec/spec-part-02.md#54-state-word)).

## N

### n = 0

Native post-quantum birth with no classical slots, two to four SLH-DSA fingerprints, and an optional initial module triple committed into the address. Creation sets `ANCHORED | MODE_PQ` with `ROTATED` clear and `commitmentHigh == 0`, emits `Configured` followed by `Migrated` and no `Discover`, and never needs MIGRA. The core stores `initPolicyHash` in `INIT_POLICY_SLOT`. `publishConfig` reverts because the account has no classical commitment. See [atomic creation](spec/spec-part-02.md#58-atomic-creation-with-full-proofs).

### Native path

Sending an operation as an ordinary transaction, without ERC-4337 ([Specification §7.1](spec/spec-part-03.md#71-native-spending)).

### Nonce

The counter of spends on each network ([Specification §5.4](spec/spec-part-02.md#54-state-word), [Specification §7.1](spec/spec-part-03.md#71-native-spending)).

## O

### OP_SET_MODULE

Configuration operation `5`: two current classical keys install, replace or clear the module of a hybrid account while `LOCK`, `MODE_PQ` and `UPGRADED` are clear. It is accepted only through standalone `config`; `updateAndSpend` rejects it with `BadEncoding`. It increments `updateNonce` and the module epoch and emits `ModuleChanged` followed by `KeyChanged`, with no `Discover` ([Specification §5.6](spec/spec-part-02.md#56-compact-calldata-format), [Specification §7.4](spec/spec-part-03.md#74-key-replacement-and-deferred-delivery)).

## P

### P-256

The NIST elliptic curve used by secure elements, passkeys and FIDO2 keys ([Specification §5.2](spec/spec-part-02.md#52-key-types), [Specification §9](spec/spec-part-03.md#9-device-compatibility)).

### P-256 precompile

The network-provided P-256 verifier at address `0x100` (EIP-7951 on Ethereum, RIP-7212 on rollups). It counts as present only if it accepts a known valid vector and refuses the same vector with one digest bit flipped ([Specification §5.2](spec/spec-part-02.md#52-key-types)).

### Passkey

A WebAuthn credential, usually P-256, stored in a device or a password manager ([Specification §5.2](spec/spec-part-02.md#52-key-types), [Specification §9](spec/spec-part-03.md#9-device-compatibility)).

### Poseidon2DeepFriBatchVerifier

A standalone experimental verifier for a Poseidon2 preimage proof using DEEP-FRI. It does not authenticate SLH-DSA signatures. [Design and measurements](poseidon2-deep-fri.md)

### Possession proof

A signature by an incoming key that shows its holder can sign ([Specification §5.7](spec/spec-part-02.md#57-signature-domains), [Specification §5.8](spec/spec-part-02.md#58-atomic-creation-with-full-proofs), [Specification §7.4](spec/spec-part-03.md#74-key-replacement-and-deferred-delivery), [Specification §7.7](spec/spec-part-03.md#77-post-quantum-certificate-and-conservative-addition)).

### Post-quantum authority

Two distinct fingerprints whose keys sign together ([Specification §6.2](spec/spec-part-02.md#62-reserve-vector-and-epoch)).

### Post-quantum ready from day one

Describes a hybrid account: fingerprints are part of the account from creation and the holder can move the account to post-quantum keys with MIGRA; until MIGRA reaches a network, spending there uses classical signatures and whoever breaks them first can spend ([Specification §1.1](spec/spec-part-01.md#11-intent), [Specification §6.1](spec/spec-part-02.md#61-reserve-at-creation), [Specification §6.4](spec/spec-part-02.md#64-migra), [Specification §10.4](spec/spec-part-04.md#104-limits-and-qualification-gates)).

### Post-quantum reserve

The set of up to four fingerprints of an account, governed separately from the classical keys ([Specification §5.3](spec/spec-part-02.md#53-configuration-commitment), [Specification §6.1](spec/spec-part-02.md#61-reserve-at-creation), [Specification §6.2](spec/spec-part-02.md#62-reserve-vector-and-epoch)).

### Post-quantum root

The hash of the reserve fingerprints and the epoch, stored in full by the account ([Specification §5.3](spec/spec-part-02.md#53-configuration-commitment)).

## Q

### Qualified network

A network on which deployment, bytecode, precompiles, fees and end-to-end operation have been verified for glaux ([Specification §4.4](spec/spec-part-01.md#44-network-and-release-qualification), [Specification §5.1](spec/spec-part-02.md#51-components-and-addresses)).

## R

### Recovery descriptor

A non-secret, versioned public record (protocol version, deployment manifest reference, clone address, creation transaction coordinates, and references to `BirthSegment` and signed history) that helps another client locate and recover an account ([Client guidance](client-guidance.md#optional-independent-exit-profile-and-recovery-descriptor)).

### Reference implementation

Code published to show and test the design. The `v0.4.0` deployments on three Sepolia testnets are historical. The current release and its audit status are tracked in the [README](../README.md#status).

### Relayer

Any party that submits a native transaction for the account and fronts the network's native gas fee; the account can reimburse the relayer in that network's native currency through an ordinary signed call in the batch, with no dedicated refund mechanism ([Specification §7.1](spec/spec-part-03.md#71-native-spending), [Specification §10.4](spec/spec-part-04.md#104-limits-and-qualification-gates)).

## S

### secp256k1

The elliptic curve of Ethereum externally owned accounts and most wallets ([Specification §5.2](spec/spec-part-02.md#52-key-types)).

### SLH-DSA

The stateless hash-based signature standard of FIPS 205; glaux uses the SHA2-128s parameter set ([Specification §5.1](spec/spec-part-02.md#51-components-and-addresses), [Specification §6.1](spec/spec-part-02.md#61-reserve-at-creation)).

### Software P-256 verifier

A deterministic contract that verifies P-256 where the precompile is missing or fails the two-vector probe; every core constructor pins its runtime by `P256_SOFT_HASH` ([Specification §5.1](spec/spec-part-02.md#51-components-and-addresses), [Specification §5.2](spec/spec-part-02.md#52-key-types)).

### Spend

An operation signed by two keys that executes a batch of calls ([Specification §7.1](spec/spec-part-03.md#71-native-spending), [Specification §7.8](spec/spec-part-03.md#78-migra-spending-and-module-replacement)).

### StarkBatchAggregator

An opt-in, permissionless ERC-7766 signature aggregator for ERC-4337 EntryPoint v0.7 in `src/modules/`. It records STARK batch headers and lets each user operation prove membership in a verified batch. It is an external contract, not an occupant of the account's module slot. No transparent STARK verifier is qualified. The local tests cover both mock verifier suites and a test-only bridge to the experimental [`TransparentFriBatchVerifier`](#transparentfribatchverifier) integration fixture (`test/modules/TransparentFriBatchVerifier.t.sol`), which does not authenticate `SLH-DSA` signatures ([STARK aggregator specification](pq-stark-aggregator-spec.md)).

### StarkBatchAggregatorV2

An opt-in ERC-7766 signature aggregator for ERC-4337 EntryPoint v0.7. It verifies and records batches of up to 128 operations under the `glaux.stark.op.v2` protocol and checks operation membership. [Wire v2 comparison](pq-stark-aggregator-spec.md#starkbatchaggregatorv2-and-the-v2-wire-protocol)

### State word

The single 32-byte storage word that holds an account's counters, flags and commitment bits ([Specification §5.4](spec/spec-part-02.md#54-state-word)).

### Submitter

Whoever sends the outer transaction on the target network. On the native path, a relayer or another sender fronts the network's native gas fee and can be reimbursed in that currency by an ordinary call in the signed batch. On ERC-4337, the bundler submits the transaction and fronts its gas. EntryPoint uses the account's deposit or the paymaster's deposit for the required prefund. At the prefund step, an anchored account attempts to cover any shortfall requested by EntryPoint from its native balance ([Specification §7.1](spec/spec-part-03.md#71-native-spending), [Specification §7.2](spec/spec-part-03.md#72-erc-4337-spending), [Specification §10.4](spec/spec-part-04.md#104-limits-and-qualification-gates)).

## T

### Threshold

The number of distinct keys needed to act: two ([Specification §1.2](spec/spec-part-01.md#12-requirements), [Specification §5.2](spec/spec-part-02.md#52-key-types), [Specification §6.2](spec/spec-part-02.md#62-reserve-vector-and-epoch)).

### TransparentFriBatchVerifier

An experimental [batch verifier](pq-stark-aggregator-spec.md) for Goldilocks FRI proximity and boundary checks with optional proof-of-work grinding. Anyone can prove an arbitrary header. The proof alone cannot authorize spending.

## U

### Usable quorum

Two distinct keys of the same group (classical or post-quantum reserve) whose private signing capability, credential availability, and domain access still function for the holder.

## W

### WebAuthn

The web standard for passkeys and security keys; glaux verifies its P-256 signatures with user presence and user verification ([Specification §5.2](spec/spec-part-02.md#52-key-types)).
