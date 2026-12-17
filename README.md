# glaux

[![ci](https://github.com/glaux-eth/glaux/actions/workflows/ci.yml/badge.svg)](https://github.com/glaux-eth/glaux/actions/workflows/ci.yml)
[![Licence: MIT](https://img.shields.io/badge/Licence-MIT-blue.svg)](docs/licences.md)

**A personal Ethereum smart account with one address across EVM chains, independent signing keys in place of a master seed phrase, and native post-quantum creation and migration.**

- **Hybrid (`n = 3` or `4`, `m = 0..4`).** Everyday spending uses any two of three or four equal classical keys with single-slot hot storage and zero post-quantum gas. An optional `SLH-DSA-SHA2-128s` reserve (`m >= 2`) can permanently retire classical signing via `MIGRA` or replace the core (`SEL_UPGRADE`) at the same address.
- **Post-quantum from creation (`n = 0`, `m = 2..4`).** Starts directly in `MODE_PQ` with two to four `SLH-DSA-SHA2-128s` keys and zero classical elliptic-curve exposure from block 0.

## Status

glaux `v0.11.0` is a reference implementation for testing. An independent external security audit and network qualification are pending. Do not use this candidate to hold real funds. The [security policy](SECURITY.md) covers disclosure, and [evidence](docs/evidence.md) records deployment and verification results.

- **Audit-ready core (`v0.6.0` `d7dfcb46` + [`slh-dsa-verifier`](https://github.com/glaux-eth/slh-dsa-verifier) `v0.1.0`).** Six frozen `CREATE2` contracts (`GlauxAccount`, `GlauxCold`, `GlauxChecks`, `GlauxEntry`, `GlauxSlhVerifier`, `P256Verifier`) and the [candidate manifest](deploy/glaux-k1-testnet-candidate.json) (`canonical: false`) are ready for independent external audit.
- **New in [`v0.11.0`](CHANGELOG.md#0110---2026-12-16).** The [opt-in contracts](#opt-in-contracts-experimental-rd-off-by-default) add an ERC-7579 policy validator and hook, a replacement core and relayable EIP-8151 vouches. The trustless L1→L2 keystore path adds `GlauxL1Header`, `GlauxOpStackL1StateRootOracle`, `GlauxArbitrumL1StateRootOracle` and `GlauxArbitrumL1BlockHashPusher`. These experiments ship off by default, outside the core audit scope. [`@glaux-eth/sdk` `0.11.0`](docs/sdk.md) adds stealth-receive sweeps and eager multichain migration and upgrade planning. The separate [`pq-stark-prover` Mainnet demo](docs/post-quantum.md#transparent-stark-prover-and-verifier) verified a four-layer recursive STARK using synthetic operation hashes.

Physical device testing, live bundler acceptance and formal [quantum random oracle model (QROM) analysis](docs/post-quantum.md) remain open.

## Live Tier 1 Testnets (`v0.6.0` pre-canonical candidate, `canonical: false`)

All six frozen core contracts are live at identical CREATE2 addresses on these four testnets. The 2026-12-17 deployment records include transaction hashes (reusing existing matching `F` and `V` contracts on Ethereum, Arbitrum, and Base Sepolia) and verified runtime code hashes.

| Network | Chain ID | Deployment record |
| --- | ---: | --- |
| Ethereum Sepolia | 11155111 | [11155111.json](deploy/chains/11155111.json) |
| Arbitrum Sepolia | 421614 | [421614.json](deploy/chains/421614.json) |
| Base Sepolia | 84532 | [84532.json](deploy/chains/84532.json) |
| OP Sepolia | 11155420 | [11155420.json](deploy/chains/11155420.json) |

See the [shared addresses, transaction hashes, and verification commands](docs/multichain.md#live-tier-1-testnets-v060-pre-canonical-candidate-canonical-false). [Planned `v0.12.0` work](docs/milestones.md#v0120-testnet-milestone) includes full end-to-end testing, live recovery, cost benchmarks, bundler interoperability, and npm publication.

## Why glaux exists

Using separate seed phrases for daily spending, experiments and long-term savings limits the impact of losing any one wallet. It also creates more backups to store and test. A stolen seed remains usable after a holder restores a backup. Glaux uses separate signing keys so that surviving keys can revoke a compromised key without changing the account address.

Smart accounts set out to remove the seed phrase and make daily signing comfortable, yet most existing categories trade seed-phrase friction for a different structural compromise:

| Account category | What it makes easier | Structural compromise |
|---|---|---|
| Single-owner or `1-of-n` passkey account | One passkey or owner signs effortlessly. | One compromised credential can drain the entire balance and, in some designs, unilaterally upgrade the account. |
| EIP-7702 delegated EOA | Adds programmable features to an existing EOA address. | The original `secp256k1` private key remains root authority and can overwrite the delegation and bypass any multisig or policy. |
| Service-cosigned, MPC, or enclave wallet | Smooth onboarding with a provider sharing signing or recovery. | An outage, censorship, policy shift, or shutdown of the backend can block or delay sovereign recovery. |
| Chain-bound multisig | Enforces a real on-chain threshold per network. | Key rotations execute per chain: retiring old keys on one network leaves them active on untouched chains, or strands funds there once discarded. |

*(For dated, named evaluations across individual wallets and smart accounts, see [docs/comparison.md](docs/comparison.md); for comparative untouched-network recovery tests, see [docs/e8-comparative-fixtures.md](docs/e8-comparative-fixtures.md).)*

## How glaux works

glaux starts from a straightforward premise: **convenience and delegation are necessary for self-custody to actually be used, as long as you never give up a clean, sovereign way out.**

Each glaux account is an immutable 52-byte EIP-1167 `CREATE2` clone for one holder. A hybrid account starts with **any 2 of 3 or 2 of 4 equal, independent classical keys**. A native post-quantum account starts with **2 to 4 `SLH-DSA-SHA2-128s` keys** and a two-key threshold. There is no administrator, vendor cosigner, global pause switch, protocol fee or underlying EOA private key.

### Works on today's EVM, with no hard fork

Everything the core needs already exists on Ethereum L1 and EVM L2s: `ecrecover`, the SHA-256 precompile, and the P-256 precompile at `0x100` (EIP-7951 / RIP-7212) where a network has it, with the pinned software `P256Verifier` where it does not. Native `n = 0` post-quantum-only accounts, the dormant `SLH-DSA-SHA2-128s` reserve, `MIGRA` and the post-quantum core replacement are ordinary contract calls. None of them waits for a post-quantum precompile, a new transaction type or a protocol upgrade.

Core `MIGRA`, `pqSpend`, `pqCert`, `SEL_UPGRADE`, and post-quantum creation use the **native transaction path** (`GlauxEntry` or direct account calls).
ERC-7562's `8,192 B` UserOperation size limit and `500,000` verification-gas cap apply to ERC-4337, which is optional for classical daily spending and opt-in modules. The native transaction path is outside those limits.

- `GlauxSlhVerifier` is `2,058 B` of runtime, keeps no storage, calls only the SHA-256 precompile and is tested against the NIST ACVP vectors for FIPS 205 ([Specification §6.1](docs/spec/spec-part-02.md#61-reserve-at-creation)).
- **Experimental R&D.** The transparent STARK contracts (`StarkBatchAggregator`, `Poseidon2DeepFriBatchVerifier`) use Keccak-256 Merkle commitments and field arithmetic, with no pairings and no trusted setup. [Poseidon2 verifier](docs/poseidon2-deep-fri.md)
- The core does not depend on protocol proposals such as EIP-7851. For the proposed [`IPostQuantumAccount` interface](https://github.com/ethereum/ERCs/pull/2327), `GlauxPqAccountFactsLens` already reports whether an account's post-quantum reserve is dormant or active ([Post-quantum comparison](docs/comparison.md#post-quantum-comparison)).
- **Experimental R&D.** Opt-in contracts target draft EIP-7851 and EIP-8151 to move an existing EOA to a post-quantum-only glaux account at the same address, disabling its `secp256k1` key one chain at a time. No network has activated those drafts. The contracts are tested in a local simulation. [Same-address EOA migration](docs/eip7851-migration.md)

### Built for the phone you already carry

glaux was designed first for self-custody on a smartphone. In the default core (modules off), two signatures are always required. In the typical setup, key `A` is a device-bound P-256 key in the phone's secure element (Secure Enclave or Android hardware keystore), key `B` is a synced passkey kept in the platform's end-to-end encrypted password manager, and key `C` is an independent recovery key, such as a hardware wallet or security key stored elsewhere. Losing `A` or `B` never locks the account: the remaining daily key and `C` replace it at the same address. A fourth key `D` lets the exit pair `C+D` replace both daily keys.

This sits well above a single-key smart wallet or a 12- or 24-word mobile hot wallet. There is no seed to phish and, in the default core, no single credential that can sign alone. Every WebAuthn signature must carry the user-presence (`UP`) and user-verification (`UV`) flags on chain, instructing conforming passkey authenticators to require the device's biometric or passcode (the contract checks the flags reported by the authenticator, not platform internals). After a loss, the phone platform's remote lock or erase cuts the device off once the command reaches it, and the remaining keys then replace `A` and `B` on chain (remote lock is a platform feature, not a contract guarantee).

The boundary is explicit: anyone who can unlock the phone and pass its user verification can use both `A` and `B`, so the two daily keys form a single compromise domain. That is not the same as two separate air-gapped devices. Holders who want hardware separation can put any seat on a hardware wallet or security key, or use an all-hardware quorum ([custody profiles](#one-account-every-custody-profile)).

### Any signer, for decades

glaux is not tied to a wallet vendor, a seed format or a hardware generation. Each classical seat accepts one of four signature formats in any mix: raw P-256 (phone secure elements and hardware keys), WebAuthn P-256 (passkeys and FIDO2 security keys), raw `secp256k1`, and `secp256k1` with a readable EIP-712 envelope (hardware and software wallets). Any device that produces one of these signatures can hold a seat in the same `2-of-3` or `2-of-4` quorum. P-256 keys keep working on networks without `0x100` through the software fallback. Reserve seats hold `SLH-DSA-SHA2-128s` keys, so a future device that signs SLH-DSA can hold a reserve seat ([Specification §5.2](docs/spec/spec-part-02.md#52-key-types)).

- **Live possession proofs.** Every key enrolled in the core (at birth, on `REPLACE`/`ADD`, or in `INIT_RESERVE`/`pqCert`) must sign on chain before it enters the account, so a mistyped key cannot lock the holder out. Modules define their own enrollment rules ([Specification §5.8](docs/spec/spec-part-02.md#58-atomic-creation-with-full-proofs)).
- **Chainless updates with atomic catch-up.** Classical key changes are signed once without chain ID or expiry and delivered immediately (`config`) or later (`updateAndSpend`). On a network the account has never touched, `GlauxEntry` deploys it from the original birth proofs, replays the ordered changes in `O(1)` memory and spends with the current keys, without any retired key. Clients can catch up and spend atomically when the update trail fits the chain's transaction gas limit (the protocol accepts up to 255 updates per batch; deep histories that exceed Osaka's EIP-7825 16.78M gas cap can be chunked across transactions) ([Replay cost curve](docs/replay-cost-curve.md), [Recovery walkthrough](docs/recovery-walkthrough.md)).
- **Dormant post-quantum reserve.** Hybrid accounts read one storage word (`STATE_SLOT`) and pay zero post-quantum gas on ordinary classical spending. Two current reserve keys (`m >= 2`) can authorize chain-agnostic `MIGRA`, which permanently retires classical signing on each network where it lands ([Specification §6.4](docs/spec/spec-part-02.md#64-migra)).
- **Holder-controlled core replacement.** Two current reserve keys can replace the core at the same address (`SEL_UPGRADE`). The signed authorization pins the destination's runtime code hash and an expiry, the destination must return the expected layout sentinel, and dispatch adds one forwarding hop. There is no global administrator ([Core upgrade channel](docs/overview.md#core-upgrade-channel)).
- **Contained modules.** Modules are off by default. When one is active, the core checks eight protected storage slots on every return (`_moduleFrameFault`), rejects EIP-7702 delegation targets (`0xef0100`), and lets the holder's keys revoke the module in `O(1)` without calling its `onUninstall` ([Module controls](docs/overview.md#opt-in-erc-7579-modularity-glaux7579adapter)).

### What sets glaux apart

- **Your backup becomes public data, not a secret.** Redundancy lives in independent signing keys rather than copied seed phrases (individual hardware wallets can still keep their own internal seeds). Lose a device, and any two surviving keys replace it at the same address without a mandatory waiting period. What you archive off-device is public data—your account address or creation record (`BirthSegment`)—never a secret that drains funds if found ([Specification §5.3](docs/spec/spec-part-02.md#53-configuration-commitment), [§7.9](docs/spec/spec-part-03.md#79-recovery)).
- **One address across EVM networks.** Constructors read no `chainId`, so matching deployments yield the same `CREATE2` address on every eligible network, including networks the account has not used yet ([Specification §5.1](docs/spec/spec-part-02.md#51-components-and-addresses)).
- **Recover without the original app, and verify addresses offline.** Given your account address or `BirthSegment` and accessible chain logs and calldata, any compatible client rebuilds published state without the original wallet app or a project server (keep creation proofs and unpublished changes saved). Before funding any counterfactual address, you can verify the address and every classical and `SLH-DSA` creation proof completely offline with zero third-party packages (`verify_address.py --proofs all`, or `verifyAddressClaim` / `glaux-sdk verify-address` in `@glaux-eth/sdk`) ([Verification guide](docs/client-guidance.md#14-verify-counterfactual-addresses-and-all-birth-proofs-offline-before-funding)).
- **Policies when you want them.** Opt-in modules add rolling 24-hour caps, transfer delays, emergency freeze and guardian cancellation before `MIGRA`, or capped daily spending after it, without changing the address ([Opt-in contracts](#opt-in-contracts-experimental-rd-off-by-default)).

## One account, every custody profile

Because the same contract supports any combination of device types in `2-of-3`, `2-of-4`, or `n = 0` PQ-only configurations, it adapts from effortless daily mobile use to an offline zero-seed cold vault or a cypherpunk hardware-wallet multisig (see [Custody profiles](docs/client-guidance.md#custody-profiles) for device-qualification scope and WebAuthn `rpId` domain considerations).

| Custody profile | Example devices | What you get | Key boundaries |
|---|---|---|---|
| **Everyday mobile + independent exit (`2-of-4`)** | `A`: phone secure element + `B`: synced passkey for daily use; `C`: hardware wallet + `D`: roaming FIDO2 security key stored offline. | Smooth daily access without a vendor cosigner; if your phone, cloud account, and original wallet app all vanish, `C+D` replace `A+B` at the same address. Pair with `GlauxClassicalPolicyModule` for daily caps, delays, and freeze. | If one unlocked phone or sync account can trigger both `A` and `B`, they form a **single compromise domain** (covering loss, not unlocked-phone theft, since core keys retain full authority). |
| **Zero-seed offline FIDO2 vault (`2-of-3` or `2-of-4`)** | Three or four roaming FIDO2 security keys (such as YubiKeys) stored offline in separate locations. | No paper seed phrases, no split backups; losing or exposing one key neither moves nor locks funds. | WebAuthn binds credentials to an `rpId`, requires user presence/verification, blind-signs without showing full calldata, and needs separate `SLH-DSA` keys for a PQ reserve. |
| **Cypherpunk / hardware-wallet or mixed quorum (`2-of-3` or `2-of-4`)** | Three or four hardware wallets with independent seeds, or two hardware wallets + two security keys. | Readable role-specific EIP-712 fields (`GlauxSpendVote`, `GlauxConfigVote`); losing one device never requires touching its seed backup. | Each hardware wallet retains its internal seed; call batches appear as `callsHash`, and chainless EIP-712 prompts depend on each hardware wallet's firmware. |
| **Native `100% PQ-only` vault (`n = 0`, `m = 2..4`)** | Two to four `SLH-DSA-SHA2-128s` keys (`m >= 3` tolerates losing one key), plus optional `MODE_PQ` policy module. | Zero classical curve exposure from block 0; two-key `pqSpend`, reserve rotation (`pqCert`), and `SEL_UPGRADE` without `MIGRA`. | Native creation uses `GlauxEntry` (outside ERC-4337 mempool limits) and emits no `Discover` log; retain the address or `BirthSegment`; formal QROM analysis remains open. |

### Why a fourth key matters

If your phone and cloud hold `A+B`, losing both leaves a 3-key account with only one surviving classical vote. Adding a fourth key lets you keep an independent exit pair (`C+D`) completely off your phone, cloud sync account, and original wallet app—ready to replace both lost keys at the same address.

```mermaid
flowchart TD
  subgraph Daily["A+B · Daily access"]
    A["A · Phone secure element"]
    B["B · Synced passkey"]
  end
  subgraph Exit["C+D · Independent exit"]
    C["C · Hardware wallet"]
    D["D · Roaming FIDO2 key"]
  end
  A --> G["Any 2 of 4 equal classical keys"]
  B --> G
  C --> G
  D --> G
  G --> W["Same deterministic CREATE2 address"]
```

**All six classical pairs hold equal core authority.** If one unlocked device or sync account can trigger both daily keys, `A+B` form a single compromise domain—the exit pair covers loss, whereas someone controlling both daily keys can still spend through the core even during a module freeze. You can enroll the fourth key at birth, add it later (`ADD`), or remove slot 3 (`REMOVE`) ([Fourth-key rules](docs/spec/spec-part-03.md#76-fourth-key-addition-and-removal)).

## Architecture at a glance

### Frozen core and account clone

The [six shared contracts](deploy/glaux-k1-testnet-candidate.json) use deterministic `CREATE2` deployment through `NICK`. The candidate uses role-specific salts in the `glaux/deploy/v1/` namespace. Canonical deployment awaits a post-audit ceremony. Each holder's clone uses the creation configuration commitment as its `CREATE2` salt. [Deployment rules](docs/spec/spec-part-02.md#51-components-and-addresses)

Constructors check dependency code hashes (`CHECKS_HASH`, `COLD_HASH`, `P256_SOFT_HASH` and `SLH_VERIFIER_HASH`). In `v0.11.0`, all 41 entries in [`codehash.lock`](codehash.lock) have identical Prague and Osaka bytecode, including `Poseidon2DeepFriBatchVerifier` and the five [EOA migration](docs/eip7851-migration.md) entries. [Release bytecode evidence](docs/evidence.md#v0110-module-and-client-evidence)

| Contract | Role |
|---|---|
| `GlauxAccount` | The clone delegates to this immutable implementation. It handles classical spending, `pqSpend`, ERC-4337 and ERC-1271. It guards module calls, enforces revocation and intercepts `SEL_UPGRADE` ([Specification §5.10](docs/spec/spec-part-02.md#510-dispatch-and-standard-interfaces)). |
| `GlauxCold` | Immutable cold runtime reached by fixed `DELEGATECALL`. Serves classical configuration changes (including `OP_SET_MODULE = 5`), `SEL_PUBLISH`, reserve certificates (`pqCert`), `MIGRA`, post-quantum module changes (`SEL_PQ_MODULE`), staged `updateAndSpend`, classical and `n = 0` PQ birth proofs, and both upgrade tags ([Specification §5.1](docs/spec/spec-part-02.md#51-components-and-addresses)). |
| `GlauxChecks` | Stateless verification contract reached via `STATICCALL`. Evaluates grammar, digests, openings, quorum predicates, upgrade authorization, and scheme classification, hosts the SLH-DSA driver, and serves the static ERC-1271 relay ([Specification §5.6](docs/spec/spec-part-02.md#56-compact-calldata-format)). |
| Account clone | EIP-1167-derived minimal proxy deployed at the holder's `CREATE2` address. Returns immediately on empty calldata so 2,300-gas transfers succeed, and delegates all other calls to `GlauxAccount` ([Specification §5.1](docs/spec/spec-part-02.md#51-components-and-addresses), [§5.9](docs/spec/spec-part-02.md#59-receiving-assets)). |
| `GlauxEntry` | Stateless, permissionless entry contract. Deploys the clone if absent, initializes it with creation proofs (hybrid or `n = 0` PQ-only), and forwards the first outgoing operation atomically in one transaction. Serves as the ERC-4337 factory and passes local ERC-6492 end-to-end tests (`test/entry/GlauxErc6492E2E.t.sol`; live third-party verifier testing pending) ([Specification §5.1](docs/spec/spec-part-02.md#51-components-and-addresses), [§5.8](docs/spec/spec-part-02.md#58-atomic-creation-with-full-proofs), [§7.3](docs/spec/spec-part-03.md#73-message-signatures)). |
| `P256Verifier` (`P256SoftVerifier` in the specification) | The core uses this pinned MIT software fallback only if the P-256 precompile (`0x100`, EIP-7951 / RIP-7212) rejects the signature and fails a two-vector probe. The probe expects acceptance of a known valid vector and rejection of a modified digest ([Specification §5.1](docs/spec/spec-part-02.md#51-components-and-addresses), [§5.2](docs/spec/spec-part-02.md#52-key-types)). |
| `GlauxSlhVerifier` | Stateless verifier for Pure SLH-DSA-SHA2-128s (FIPS 205, empty context, 32-byte digest): `2,058 B` runtime, storage-free, SHA-256 precompile only, tested against the NIST ACVP vectors ([Specification §5.1](docs/spec/spec-part-02.md#51-components-and-addresses), [§6.1](docs/spec/spec-part-02.md#61-reserve-at-creation)). |

### Opt-in contracts (experimental R&D, off by default)

All contracts below ship in `v0.11.0` outside the frozen core audit scope. Each is pinned in `codehash.lock` with `canonical: false` and needs its own audit and qualification before use. [Module evidence](docs/evidence.md#v0110-module-and-client-evidence)

| Contract | Role and limits |
|---|---|
| `Glaux7579Adapter` `1.1.0` | ERC-7579 adapter for validators, executors and hooks. Only aggregators authorized through `setAggregator` can participate. `uninstallModule` calls the submodule's `onUninstall`. `forceUninstallModule` skips that callback. [ERC-7579 interop](docs/erc7579-interop.md) |
| `GlauxClassicalPolicyValidator` | Installs as both validator and hook in the adapter. Validation avoids `TIMESTAMP` and `TSTORE`. |
| `GlauxCoreReplacementV2` | An opt-in [core upgrade](docs/post-quantum.md#core-upgrade-channel) target with a pluggable `IPqCoreVerifier`. |
| `FalconSessionValidator` | Validator inside the adapter for bounded Falcon-512 sessions. It requires a separate verifier. |
| `GlauxClassicalPolicyModule` | Anti-theft policy before `MIGRA`. Caps immediate spending per asset and counterparty over a rolling 24 hours. Approvals must start from zero and count against the cap until a full day after revocation. Larger transfers can queue for 1 hour to 30 days. An optional guardian can freeze module spending (`emergencyFreeze`) or cancel a queued transfer. Each role has its own cancellation fee ring (`EMERGENCY_FEE_RING_TAG`). A freeze bypasses every ring. Two classical keys can still spend through the core. |
| `GlauxPqDailyModule` | In `MODE_PQ`, checks EIP-712 daily authorizations with per-operation limits and fixed-period token and fee caps. [Daily spending](docs/pq-daily-aggregation.md) |
| `GlauxPqPolicyModule` | In `MODE_PQ`, applies rolling 24-hour spending and fee limits, a delay queue for allowlisted transfers and an emergency freeze. The daily operating key and the reserve can both freeze spending. Only the reserve can lift the freeze or replace the operating key (`setAuthority`), so a compromised daily key can be retired without moving funds. |
| `StarkBatchAggregator` | Experimental EntryPoint v0.7 `IAggregator`. Checks batch membership against a registered root and relies on an external proof verifier. Its constructor pins `SCHEME_ID` to `0x01` for SLH-DSA-SHA2-128s (used in the Poseidon2 integration test) or `0x03` for the experimental `P2SPX-C-GL8-128s` companion verifier. [Batch design](docs/pq-stark-aggregator-spec.md) |
| `Poseidon2DeepFriBatchVerifier` | Standalone experimental STARK verifier using Goldilocks `Fp²` DEEP-ALI with deduplicated Merkle FRI and a Keccak-256 transcript, with no pairings. `11,225 B` runtime, identical on Prague and Osaka. Direct `verifyExperimentalPreimageProof` calls measured `1.02M` to `1.73M` gas across three parameter sets. It proves knowledge of a Poseidon2 preimage of a pinned commitment, is not zero-knowledge and can disclose its witness. It does not verify SLH-DSA signatures and must never authorize spending on its own. [Design and measurements](docs/poseidon2-deep-fri.md) |
| `GlauxStarkDailyValidator` | ERC-7579 validator that checks the operation's signer IDs against the account's enrolled keys and threshold before returning the pinned aggregator. It adopts the aggregator's immutable `SCHEME_ID` at deployment. |
| `TransparentFriBatchVerifier` | **Experimental. Anyone can prove an arbitrary header.** Checks Goldilocks FRI proximity and boundary openings with configurable proof-of-work grinding. It cannot authenticate `SLH-DSA` signatures and must never authorize spending on its own. |
| `GlauxKeystoreAnchor` | Records ordered L1 checkpoints for reserve rotations and migration. Two current `SLH-DSA` keys authorize each step. [Keystore proofs](docs/l1-l2-keystore-proofs.md) |
| `GlauxL2KeystoreAdapter` | Advances an L2 mirror with account and storage Merkle Patricia proofs. The OP Stack and Arbitrum oracles authenticate an L1 state root through rollup derivation. Wait for the destination L2 block containing the import to reach finality before relying on the checkpoint. `effectiveStateWithBlock` identifies the proven L1 block. A newer checkpoint may exist. [Finality requirements](docs/l1-l2-keystore-proofs.md#5-what-proves-ethereum-finality) |
| `GlauxPqAccountFactsLens`, `GlauxPqAccountFactsShim`, `GlauxPqAccountFactsAdapter` | A standalone reader, single-account shim and ERC-7579 fallback handler expose `isPqMode()` and `pqRoot()` under the proposed [`IPostQuantumAccount` interface](https://github.com/ethereum/ERCs/pull/2327), so a client can tell a dormant reserve (classical spending still active) from an active post-quantum mode. Installed modules need separate checks. |
| `Glaux7851Shell`, `Glaux7851Migration`, `Glaux8151VouchModule`, `Glaux7851AccountFactsLens` | Same-address EOA migration under draft EIP-7851 and EIP-8151. One EOA-signed transaction writes a two-to-four-key `SLH-DSA` configuration, proves it with a live `pqSpend`, then executes `SETSELFDELEGATE` (`0xA7`) to delegate permanently to an ordinary glaux clone (`0xef0101`). The module supports call-scoped vouches inside `pqSpend` and relayable vouches authorized by the live reserve. The lens checks the module pin before reporting migrated accounts. Measured only in a local simulation, per chain. [EOA migration](docs/eip7851-migration.md) |

**Spending controls.** The three `MODULE_SLOT` spending modules (`GlauxClassicalPolicyModule`, `GlauxPqDailyModule` and `GlauxPqPolicyModule`) bind gas fields and ERC-4337 paymaster data to the signature. For supported token calls they accept an empty successful return or a single 32-byte word equal to one (`SafeERC20`-style handling for tokens such as USDT). Both slot-based policy modules apply freezes at validation and cap their cost at one operation per unfreeze. `GlauxClassicalPolicyValidator` gates execution through its ERC-7579 hook when installed in `Glaux7579Adapter`.

**Reserve updates.** Deliver signed certificates in root order, 1–4 per `pqCert` call or 0–4 at the start of `MIGRA`. A reserve with three or four independent keys can lose one and still authorize migration or an upgrade. [Reserve rules](docs/spec/spec-part-02.md#62-reserve-vector-and-epoch)

**Activation and revocation.** Two classical votes can set a module with `OP_SET_MODULE = 5` through standalone `config` only. `updateAndSpend` rejects it. Post-quantum authorization can select a module at `n = 0` creation, during `MIGRA` or via `SEL_PQ_MODULE`. The frozen core can record the hash of a module starting with `0xef0100` in storage. At forwarding time it rejects that prefix on every module route. A fresh `initPolicyHash` isolates a new adapter activation on the base core. An upgraded copy preserves `INIT_POLICY_SLOT` and relies on epoch rotation. [Module lifecycle](docs/overview.md#opt-in-erc-7579-modularity-glaux7579adapter)

**Companion proof on Ethereum Mainnet.** The 2026-12-16 [verification-only demo](docs/post-quantum.md#transparent-stark-prover-and-verifier) verified 128 FIPS 205 `SLH-DSA-SHA2-128s` signatures in a four-layer recursive STARK (`L0 → L1a → L1b → L2`) for **38,277 gas per signature** including calldata. The [`SlhRecursiveBatchVerifier` contract verified on Etherscan](https://etherscan.io/address/0xF54f7a39d4851849eb87039f0E59B0539dC6C7b9#code) ran on synthetic operation hashes in the unaudited demo. [`glaux-eth/pq-stark-prover v0.3.1`](https://github.com/glaux-eth/pq-stark-prover/releases/tag/v0.3.1) preserves the demo bytecode from `v0.3.0` and reports 388/388 Foundry tests passing across 28 suites on each fork. [Companion release evidence](https://github.com/glaux-eth/pq-stark-prover/blob/v0.3.1/docs/evidence-v3.md)

**Verification limits.** No STARK verifier, proof program or parameter set is qualified. The local [FRI](scripts/stark/fri_batch_prover.py) and [DEEP-FRI](scripts/stark/deep_fri_prover.py) experiments cannot authenticate SLH-DSA signatures. The archived [Falcon-512 benchmark](https://github.com/glaux-eth/pq-compact-module) remains a separate reference. Local tests use mocks and fixtures for its interface.

### TypeScript SDK for wallet builders

[`@glaux-eth/sdk` `0.11.0`](docs/sdk.md) has two runtime dependencies, `@noble/curves` and `@noble/hashes`. All 1,099 tests across 71 [SDK suites](docs/sdk.md#development) passed. The SDK supports three wallet workflows.

1. **Verify before funding.** Check a counterfactual address and every classical and `SLH-DSA` birth proof offline, either with the SDK CLI (`glaux-sdk verify-address`) or independently with the standard-library-only Python [`verify_address.py --proofs all`](scripts/tools/verify_address.py). `preflightGuards` checks destinations for lookalike addresses and EIP-7702 delegate pins, and `auditPasskeyRpIds` flags passkeys that share a relying party ID before two seats end up in one failure domain. [Address verification](docs/client-guidance.md#14-verify-counterfactual-addresses-and-all-birth-proofs-offline-before-funding)
2. **Recover and resume without a vendor server.** Discover accounts and rebuild state from published chain history, restore and resume a `GlauxVault`, and plan a multichain fan-out that reports diverging copies. Recovery descriptors export as AES-256-GCM encrypted backups (`glaux.encrypted-backup.v1`) that any client can open with the secret. An [independent intent verifier](sdk/src/intent/verifier.ts) decodes account calldata and flags risks such as unlimited approvals before signing. The SDK supports EIP-5792 wallet calls and EntryPoint v0.7 operations with v0.8 and v0.9 hashing. [Recovery](docs/sdk.md#recovery)
3. **Reserve durably before signing.** `guardBeforeSign` records each authorization position before any signature exists. The Node `FileJournalStore` takes an exclusive lock, writes a temporary file, syncs it with `fsync`, renames it atomically and syncs the directory, so a crash cannot leave a window for two conflicting signatures at the same position. [Anti-equivocation journal](docs/sdk.md#anti-equivocation-journal)

### Assurance at a glance

These are local test-bench results. Each figure applies to the scope named.

| Check | `v0.11.0` result |
|---|---|
| Lock entries with identical Prague and Osaka bytecode | 41/41 |
| LCOV branch coverage | 100.00% across all 31 executable `src/` files (1,217/1,217 branches) |
| Targeted mutation catalog | 83 mutants across 19 module sources |
| Strict Osaka size suite (`GlauxSize`) | 39/39 tests |

The mutation catalog expanded to 119 targets after `v0.11.0`, with local Foundry runs killing 29/29 core targets and 7/7 `GlauxCoreReplacementV2` upgrade targets.

See [evidence](docs/evidence.md) for the full matrix and the open qualification work.

See the [architecture walkthrough](docs/overview.md), [mechanism catalogue](docs/primitives.md) and [protocol specification](docs/spec/README.md).

## Design boundaries and threat model

The following boundaries are permanent design choices of the contract layer. Full adversary analysis and operational rules live in [docs/threat-model.md](docs/threat-model.md) and [docs/client-guidance.md](docs/client-guidance.md).

**No single-key recovery.** Recovery requires two distinct keys from the applicable group. Before `MIGRA` (on hybrid accounts), two classical keys authorize classical spending and key changes. Two distinct current `SLH-DSA` reserve keys authorize chain-agnostic `MIGRA` and core replacement (`SEL_UPGRADE`), which can activate before `MIGRA`. After `MIGRA`—and from block 0 on native `n = 0` PQ-only accounts—two current reserve keys authorize built-in `SLH-DSA` spending and module changes ([Specification §6.4](docs/spec/spec-part-02.md#64-migra), [§6.5](docs/spec/spec-part-02.md#65-spending-after-migra), [§8](docs/spec/spec-part-03.md#8-code-upgrades), [Keys left and what can be recovered](docs/client-guidance.md#keys-left-and-what-can-be-recovered)).

| Keys still usable | Recovery | How |
|---|---|---|
| Two or more classical keys | yes | Before `MIGRA`, replace lost classical keys with `REPLACE` and deliver the signed change on each network using the published history and gas on that network ([Specification §7.9](docs/spec/spec-part-03.md#79-recovery)). |
| Zero or one classical key and two or more reserve keys | yes | With two distinct current SLH-DSA reserve keys, authorize chain-agnostic `MIGRA` (if not already in `MODE_PQ` or born `n = 0`) and core replacement (`SEL_UPGRADE`). In `MODE_PQ`, spending uses built-in two-key SLH-DSA or an installed PQ module ([Specification §6.4](docs/spec/spec-part-02.md#64-migra), [§6.5](docs/spec/spec-part-02.md#65-spending-after-migra), [§8](docs/spec/spec-part-03.md#8-code-upgrades)). |
| One classical key and fewer than two reserve keys | no | A classical key and a reserve key cannot combine to authorize a classical key change, `MIGRA`, or core replacement ([Specification §1.3](docs/spec/spec-part-01.md#13-non-goals), [§6.2](docs/spec/spec-part-02.md#62-reserve-vector-and-epoch), [§7.9](docs/spec/spec-part-03.md#79-recovery)). |
| Any single key alone | no | Recovery requires two distinct keys from the same group ([Specification §1.3](docs/spec/spec-part-01.md#13-non-goals), [§6.2](docs/spec/spec-part-02.md#62-reserve-vector-and-epoch), [§7.9](docs/spec/spec-part-03.md#79-recovery)). |

**Permanent operational trade-offs and non-goals:**

- **Lagging networks and equivocation.** Because key changes can be delivered immediately or deferred, old keys stay valid on any lagging network until undelivered changes arrive, and signing two conflicting changes for the same change counter forks the account across networks ([Specification §5.7](docs/spec/spec-part-02.md#57-signature-domains), [§7.4](docs/spec/spec-part-03.md#74-key-replacement-and-deferred-delivery), [§10.4](docs/spec/spec-part-04.md#104-limits-and-qualification-gates)).
- **Hybrid `MIGRA` races vs native `n = 0` PQ birth.** On hybrid accounts before `MIGRA`, classical signatures authorize spending and whoever breaks them first can spend; `MIGRA` is a per-network race with no automatic alarm, accounts with fewer than two fingerprints have no post-quantum authority, and creation with fingerprints (hybrid or `n = 0`) uses the native path only because `SLH-DSA` signatures exceed standard ERC-4337 mempool limits. Accounts born with `n = 0` eliminate the classical window entirely from block 0 ([Specification §5.8](docs/spec/spec-part-02.md#58-atomic-creation-with-full-proofs), [§6.1](docs/spec/spec-part-02.md#61-reserve-at-creation), [§6.4](docs/spec/spec-part-02.md#64-migra), [§7.2](docs/spec/spec-part-03.md#72-erc-4337-spending), [§10.4](docs/spec/spec-part-04.md#104-limits-and-qualification-gates)).
- **Minimal core with opt-in external policy modules.** The immutable core enforces no on-chain roles, spending limits, waiting periods, L1 registry, remote lock, vetoes, transaction privacy, MPC threshold signatures, or project-paid gas. Holders can select `Glaux7579Adapter` for validators and hooks, `GlauxClassicalPolicyModule` before `MIGRA`, or one of two `MODE_PQ` modules (`GlauxPqDailyModule` and `GlauxPqPolicyModule`). Caps, delays and emergency freezes apply only to operations routed through the relevant module. A delegated module runs in the account’s storage context and can move funds while active, so modules require independent audit and qualification ([Specification §1.3](docs/spec/spec-part-01.md#13-non-goals), [architectural rationale](docs/overview.md#architectural-rationale-and-contract-vs-client-boundary)).
- **Submitters and network gas.** Someone must send each transaction on the network where the account acts. The account can bear the gas cost from its own native balance on that network through the ERC-4337 EntryPoint (unless a paymaster pays) or via a refund call in a native batch, with no cross-network gas payment ([Specification §7.1](docs/spec/spec-part-03.md#71-native-spending), [§7.2](docs/spec/spec-part-03.md#72-erc-4337-spending), [§10.4](docs/spec/spec-part-04.md#104-limits-and-qualification-gates)).
- **Recovery requires chain history and account discovery data.** Server-free recovery requires the account address or `BirthSegment`, accessible on-chain events and calldata (or independently preserved off-chain copies), usable signers, and native gas. `Configured`, `KeyChanged`, and `PqChanged` carry no `indexed` fields; only `Discover(bytes32 indexed slotHash)`, emitted for each classical slot at birth and for each incoming key of `REPLACE` or `ADD`, lets a holder of one surviving classical key find candidate accounts by slot hash. Any contract can emit a spoofed `Discover`, and an installed module (`moduleEpoch > 0`, including one installed through `OP_SET_MODULE` while `MODE_PQ` is clear) can emit one from the account address. The recovery tooling therefore accepts a candidate only if, at one fixed block `B`, its code is the canonical 52-byte clone runtime, `ANCHORED` is set, `MODE_PQ` is clear, and the slot hash holds a seat in the active configuration rebuilt from signed birth and update calldata and checked against the stored commitment ([Specification §7.9](docs/spec/spec-part-03.md#79-recovery)). Without a locator or a surviving classical key, classical discovery requires a full-chain `topic0` scan and verification of candidate clones. The SDK and Python discovery functions exclude native `n = 0` and migrated copies. Retain the address, `BirthSegment`, or recovery descriptor for known-address reconstruction. Pruned RPC logs can block recovery, unpublished authorizations cannot be rebuilt from chain data, and pre-creation deposits become inaccessible if creation proofs can no longer be produced ([Specification §5.8](docs/spec/spec-part-02.md#58-atomic-creation-with-full-proofs), [§7.9](docs/spec/spec-part-03.md#79-recovery), [§10.4](docs/spec/spec-part-04.md#104-limits-and-qualification-gates)).
- **Single-holder threat model and correlated or third-party keys.** The core security analysis assumes one holder controls the key seats. Two keys usable from one unlocked device or one sync account form a single compromise domain: someone who gains access to it can sign with both. Per-slot vote binding and the ten-pair on-chain quorum security theorem are analyzed alongside the information-theoretic boundary for correlated keys in [docs/quorum-and-r-value-analysis.md](docs/quorum-and-r-value-analysis.md), while external audit verification remains open ([Specification §3](docs/spec/spec-part-01.md#3-assumptions), [§5.7](docs/spec/spec-part-02.md#57-signature-domains), [§10.1](docs/spec/spec-part-04.md#101-assets-and-adversaries)–[§10.2](docs/spec/spec-part-04.md#102-guarantees)).
- **Nonce-less ERC-1271 messages.** Signed ERC-1271 messages leave no on-chain nonce trace. Before expiry and `MIGRA`, the votes verify with a current opening whenever both signing slots hold their signed indices and typed key hashes; restoring those slots can make the same votes valid again. Changing an unrelated seat, the salt, or the reserve invalidates only the serialized opening, which a holder can rebuild using the original signer key preimages and configuration events ([Specification §7.3](docs/spec/spec-part-03.md#73-message-signatures)).

## Build and verify

With the toolchain installed, `src/` builds offline using only sources under `src/`. A full checkout setup also fetches and verifies the pinned `account-abstraction` dependency for tests and installs the locked Python packages. The documented toolchain pins Foundry `1.7.1`, `solc 0.8.28` for the glaux contracts (`solc 0.8.21` for the vendored software P-256 verifier), and Python `3.12`, with canonical contract settings using the legacy compiler pipeline, EVM target `prague`, optimizer enabled with `10,000` runs, and `bytecode_hash = "none"` ([Specification §5.1](docs/spec/spec-part-02.md#51-components-and-addresses)). Deployed bytecode is reproducible from source alone, and a code-hash lock fails CI on unrecorded bytecode changes ([Specification §5.1](docs/spec/spec-part-02.md#51-components-and-addresses)).

To verify a counterfactual glaux address and all its classical and `SLH-DSA` birth proofs completely offline before sending funds, run the zero-dependency verifier:

```bash
python3 -I -S scripts/tools/verify_address.py --proofs all \
  --init-hash "$GLAUX_INIT_HASH" birth-artifact.json
```

Set `GLAUX_INIT_HASH` to the independently verified clone initcode hash for the target deployment.

Follow [BUILDING.md](BUILDING.md) to build and test a clean checkout. For `v0.11.0`, CI runs Solidity tests on Prague and Osaka, all `15,057` `ParityRead` oracle vectors, strict Osaka size checks and full-tree LCOV branch coverage. The main test steps exclude `541` methods on Prague and `616` on Osaka. The `GlauxCoreReplacementV2` validation trace runs separately at `-vvv`. Both return-guard tests also run at `-vvv` on each profile. [Solidity CI scope and exclusions](docs/evidence.md#current-ci-scope-and-exclusions)

The [CI workflow](.github/workflows/ci.yml) also checks `CHECKS_HASH`, Prague and Osaka bytecode identity against `codehash.lock`, public documentation consistency, and tracked-tree hygiene. [Contribution requirements](CONTRIBUTING.md)

## Documentation

Reading paths

- **Account holder:** [docs/overview.md](docs/overview.md) → [docs/recovery-walkthrough.md](docs/recovery-walkthrough.md) → [docs/faq.md](docs/faq.md)
- **Wallet integrator:** [docs/overview.md](docs/overview.md) → [docs/client-guidance.md](docs/client-guidance.md) → [docs/spec/](docs/spec/README.md)
- **Security reviewer:** [docs/threat-model.md](docs/threat-model.md) → [docs/spec/](docs/spec/README.md) → [docs/evidence.md](docs/evidence.md)

The English normative specification lives in [docs/spec/](docs/spec/README.md).

- [docs/overview.md](docs/overview.md) — technical overview of the account model, opt-in ERC-7579, `n = 0` PQ-only birth, architecture, and design choices.
- [docs/recovery-walkthrough.md](docs/recovery-walkthrough.md) — step-by-step account lifecycle from birth through phone/cloud loss, independent recovery, and untouched networks.
- [docs/evidence.md](docs/evidence.md) — public verification matrix, CI scope, and open empirical questions.
- [docs/concepts.md](docs/concepts.md) — core concepts: key slots, commitments, delivery policy, reserve, and MIGRA.
- [docs/primitives.md](docs/primitives.md) — full catalogue of primitives, guarantees, declared limits, and prior-art references.
- [docs/keys-and-signatures.md](docs/keys-and-signatures.md) — classical key types, device classes, WebAuthn rules, EIP-712 envelope, and signing domains.
- [docs/multichain.md](docs/multichain.md) — deterministic addresses, immediate vs deferred delivery, lagging networks, and on-chain recovery.
- [docs/post-quantum.md](docs/post-quantum.md) — post-quantum reserve, certificates, MIGRA, `n = 0` PQ-only birth, post-migration modules, and declared risks.
- [docs/eip7851-migration.md](docs/eip7851-migration.md) — same-address migration of an existing EOA to a post-quantum-only account under draft EIP-7851 and EIP-8151: design, local simulation results, per-chain limits, and notes for implementers.
- [docs/threat-model.md](docs/threat-model.md) — assets, adversaries, guarantees, declared limits, and open proof obligations.
- [docs/client-guidance.md](docs/client-guidance.md) — safeguards, optional Independent Exit Profile, recovery descriptor, opt-in ERC-7579, `n = 0` PQ birth, offline address verification, and operational rules for wallets integrating glaux.
- [docs/sdk.md](docs/sdk.md) — technical reference for the TypeScript client SDK `@glaux-eth/sdk` (`0.11.0`, [`sdk/`](sdk/README.md)).
- [docs/pq-daily-aggregation.md](docs/pq-daily-aggregation.md) — stateless post-quantum daily authorization with the opt-in `GlauxPqDailyModule` and `GlauxPqPolicyModule`.
- [docs/pq-stark-aggregator-spec.md](docs/pq-stark-aggregator-spec.md) — experimental batch aggregation with `StarkBatchAggregator` and the limits of FRI verification.
- [docs/poseidon2-deep-fri.md](docs/poseidon2-deep-fri.md) — the experimental Poseidon2 DEEP-ALI and Merkle FRI verifier: statement, transcript, proof layout and local gas measurements.
- [docs/pq-aa-matrix.md](docs/pq-aa-matrix.md) — PQ-AA compatibility matrix: simulation, admission, and inclusion across networks.
- [docs/erc7579-interop.md](docs/erc7579-interop.md) — ERC-7579 module interoperability through `Glaux7579Adapter`.
- [docs/bundler-and-erc6492.md](docs/bundler-and-erc6492.md) — ERC-4337 bundler qualification and ERC-6492 verification.
- [docs/recovery-proof-runbook.md](docs/recovery-proof-runbook.md) — public recovery proof runbook: collection and verification procedure.
- [docs/l1-l2-keystore-proofs.md](docs/l1-l2-keystore-proofs.md) — L1 checkpoints, L2 proof verification and the limits of keystore mirroring.
- [docs/replay-cost-curve.md](docs/replay-cost-curve.md) — long-history replay cost curve.
- [docs/e8-comparative-fixtures.md](docs/e8-comparative-fixtures.md) — comparative untouched-network recovery fixtures across four smart-account stacks.
- [Wallet comparison](docs/comparison.md) covers signing authority, recovery across networks and fees.
- [docs/whitepaper.md](docs/whitepaper.md) — technical whitepaper.
- [docs/milestones.md](docs/milestones.md) — public roadmap, release phases, open items after `v0.1.0`, and open problems.
- [docs/faq.md](docs/faq.md) — short answers to common questions.
- [docs/glossary.md](docs/glossary.md) — public terms and definitions.
- [docs/licences.md](docs/licences.md) — licences of contracts, vendored dependencies, and test-only material.

## Licence

The glaux contract source is licensed under MIT ([Specification §1.2](docs/spec/spec-part-01.md#12-requirements)). Vendored Solidity and direct Python dependencies carry permissive licences except test-only tooling:

- `forge-std` (tests) is MIT or Apache-2.0. `p256-verifier` is MIT and is compiled for tests and optional deployment as `P256SoftVerifier`. The [licence inventory](docs/licences.md) lists the MIT test-only dependency used through `account-abstraction` and imported directly by the [annual cost comparison](test/comparison/SafeEoaAnnualMatrix.t.sol) and [PQ spend cost matrix](test/gas/PqSpendUsdMatrix.t.sol).
- `account-abstraction` `v0.7.0` is excluded from the committed release tree. CI fetches and verifies it for tests only. Its package-root licence is GPL-3.0, and sources used in tests carry GPL-3.0, GPL-3.0-only, and LGPL-3.0-only identifiers.
- Python tooling: `eth-account`, `web3`, `eth-abi`, `eth-utils`, `pytest`, `ruff` (MIT); `cryptography` (Apache-2.0 or BSD-3-Clause); external Solidity compilers are GPL-3.0, and transitive Python licences (`certifi` MPL-2.0, `typing-extensions`/`bitarray`/`aiohappyeyeballs` PSF-2.0, `regex` Apache-2.0 and CNRI-Python, `pycryptodome` BSD and Public Domain, `cffi` MIT-0) are detailed in [docs/licences.md](docs/licences.md).
- Two test-only exceptions apply: the NIST ACVP test vectors (used to test the SLH-DSA verifier, [Specification §11.3-bis](docs/spec/spec-part-04.md#113-bis-reserve-and-wrapper-qualification)) and the Unlicense file in `account-abstraction`.

No patent review has been performed; this is not legal advice.

## Contributing

The repository is [`github.com/glaux-eth/glaux`](https://github.com/glaux-eth/glaux). Contributions are welcome through [issues](https://github.com/glaux-eth/glaux/issues) and [pull requests](https://github.com/glaux-eth/glaux/pulls); pull requests are reviewed and merged by the repository owner. See [CONTRIBUTING.md](CONTRIBUTING.md) for repository constraints and [SECURITY.md](SECURITY.md) for vulnerability reporting.

## Contact

[glaux-eth@protonmail.com](mailto:glaux-eth@protonmail.com)

---

Author: Samuele Martinalli ([@bernalli](https://github.com/bernalli))

AI tools assisted with implementation and review.
