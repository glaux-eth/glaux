# glaux

[![ci](https://github.com/glaux-eth/glaux/actions/workflows/ci.yml/badge.svg)](https://github.com/glaux-eth/glaux/actions/workflows/ci.yml)
[![Licence: MIT](https://img.shields.io/badge/Licence-MIT-blue.svg)](docs/licences.md)

**A personal Ethereum smart account designed for real-world self-custody: no master seed phrase, no wallet-provider lock-in, one address across EVM chains, and built to evolve over decades—including post-quantum birth and migration.**

- **Hybrid (`n = 3` or `4`, `m = 0..4`).** Everyday spending uses any two of three or four equal classical keys with single-slot hot storage and zero post-quantum gas. An optional `SLH-DSA-SHA2-128s` reserve (`m >= 2`) can permanently retire classical signing via `MIGRA` or replace the core (`SEL_UPGRADE`) at the same address.
- **Post-quantum from creation (`n = 0`, `m = 2..4`).** Starts directly in `MODE_PQ` with two to four `SLH-DSA-SHA2-128s` keys and zero classical elliptic-curve exposure from block 0.

## Status

**Unaudited reference implementation.** Release `v0.9.0` (2026-12-14) is an unbroadcast candidate for the local test bench only. **Do not use this candidate to hold real funds.**

The six core contracts and [candidate manifest](deploy/glaux-k1-testnet-candidate.json) remain frozen at `v0.6.0` (`d7dfcb46`, `canonical: false`, omitting `chains`, which the SDK normalizes to `chains: {}`). The [Sepolia deployments](docs/evidence.md#public-testnet-candidate-deployment-canonical-false) on Ethereum, Base and Arbitrum on 2026-12-10 used `v0.4.0`. Release `v0.9.0` expands the [opt-in modules](#opt-in-contracts-in-v090) and [TypeScript SDK](docs/sdk.md). Network qualification, physical device testing, live bundler acceptance, formal [quantum random oracle model (QROM) analysis](docs/post-quantum.md), and an external audit remain open.

## Why glaux exists

True self-custody for an individual has long been stuck in a painful trade-off between real security and everyday convenience—and the root of that problem is the seed phrase.

Seed phrases are genuinely secure, yet deeply inconvenient in practice. Anyone who spends more than a few months in crypto does not keep everything in one wallet: you separate daily spending, experiments, and long-term savings, for the same reason you do not keep all your money in one bank. The difference is that if a bank account is compromised, payment networks and legal recourse can usually make you whole (deposit insurance covers bank failure rather than theft); when a crypto wallet is drained on chain, the transfer is final, and restoring a backup seed never revokes a stolen copy. That makes seed storage critical. Yet if you secure multiple wallets properly—writing each seed down, splitting it into pieces, duplicating each backup, and storing every fragment in a separate physical location—that extreme security turns into an operational weakness. Managing, remembering, and testing all those copies becomes so fragile that most people either cut corners (putting a full seed in a password manager or on a single sheet of paper) or abandon self-custody altogether for exchanges and ETFs, losing the core point of self-custody and decentralization.

Smart accounts set out to remove the seed phrase and make daily signing comfortable, yet most existing categories trade seed-phrase friction for a different structural compromise:

| Account category | What it makes easier | Structural compromise |
|---|---|---|
| Single-owner or `1-of-n` passkey account | One passkey or owner signs effortlessly. | One compromised credential can drain the entire balance and, in some designs, unilaterally upgrade the account. |
| EIP-7702 delegated EOA | Adds programmable features to an existing EOA address. | The original `secp256k1` private key remains permanent root authority—able to overwrite the delegation and bypass any multisig or policy. |
| Service-cosigned, MPC, or enclave wallet | Smooth onboarding with a provider sharing signing or recovery. | An outage, censorship, policy shift, or shutdown of the backend can block or delay sovereign recovery. |
| Chain-bound multisig | Enforces a real on-chain threshold per network. | Key rotations execute per chain: retiring old keys on one network leaves them active on untouched chains, or strands funds there once discarded. |

*(For dated, named evaluations across individual wallets and smart accounts, see [docs/comparison.md](docs/comparison.md); for comparative untouched-network recovery tests, see [docs/e8-comparative-fixtures.md](docs/e8-comparative-fixtures.md).)*

## How glaux works

glaux starts from a straightforward premise: **convenience and delegation are necessary for self-custody to actually be used, as long as you never give up a clean, sovereign way out.**

Built specifically for one individual (not teams, DAOs, or corporate treasuries), every glaux account is an immutable 52-byte EIP-1167 `CREATE2` clone controlled by **any 2 of 3 or 2 of 4 equal, independent classical keys**—or **2 to 4 `SLH-DSA-SHA2-128s` keys** from day one. There is no administrator, no vendor cosigner, no global pause switch, no protocol fee, and no underlying EOA private key.

### What sets glaux apart

- **Your backup becomes public data, not a secret.** Redundancy lives in independent signing keys rather than copied seed phrases (individual hardware wallets can still keep their own internal seeds). Lose a device, and any two surviving keys replace it at the same address without a mandatory waiting period. What you archive off-device is public data—your account address or creation record (`BirthSegment`)—never a secret that drains funds if found ([Specification §5.3](docs/spec/spec-part-02.md#53-configuration-commitment), [§7.9](docs/spec/spec-part-03.md#79-recovery)).
- **Mix devices freely—and verify every incoming key on chain.** Each classical slot accepts a phone secure element (`P256_RAW`), a synced passkey or roaming FIDO2 security key (`P256_WEBAUTHN`), a raw `secp256k1` key (`SECP256K1_RAW`), or a hardware/software wallet signing readable chain-agnostic EIP-712 data (`SECP256K1_EIP712`), in any homogeneous or mixed combination. Every enrolled key—at birth, on `REPLACE`/`ADD`, or in `INIT_RESERVE`/`pqCert`—must verify a live possession proof on chain before entering the account, preventing bricked accounts from mistyped keys ([Specification §5.2](docs/spec/spec-part-02.md#52-key-types), [§5.8](docs/spec/spec-part-02.md#58-atomic-creation-with-full-proofs)).
- **One address across EVM networks and 1-tx recovery on untouched chains.** Constructors read no `chainId`, so matching deployments yield the same `CREATE2` address everywhere. Classical key changes are signed once without chain ID or expiry and can be delivered immediately (`config`) or later (`updateAndSpend`). On an untouched network holding pre-creation funds, `GlauxEntry` deploys the account from original birth proofs, replays up to 255 ordered key changes in `O(1)` memory, and spends with your current keys in a single atomic transaction—without needing retired keys ([Recovery walkthrough](docs/recovery-walkthrough.md)).
- **Recover without the original app, and verify addresses offline.** Given your account address or `BirthSegment` and accessible chain logs and calldata, any compatible client rebuilds published state without the original wallet app or a project server (keep creation proofs and unpublished changes saved). Before funding any counterfactual address, you can verify the address and every classical and `SLH-DSA` creation proof completely offline with zero third-party packages (`verify_address.py --proofs all`, or `verifyAddressClaim` / `glaux-sdk verify-address` in `@glaux-eth/sdk`) ([Verification guide](docs/client-guidance.md#14-verify-counterfactual-addresses-and-all-birth-proofs-offline-before-funding)).
- **Modular when you want it, minimal and guarded by default.** ERC-7579 and spending policies are **off by default** (zero third-party `DELEGATECALL`s). When you opt in—via `Glaux7579Adapter` or a direct policy module for rolling 24-hour caps, transfer delays, emergency freeze, and guardian cancellation—the core checks eight protected storage slots on every return (`_moduleFrameFault`), rejects EIP-7702 delegation targets (`0xef0100`), and lets your keys revoke any module in `O(1)` without trusting `onUninstall` ([Module controls](docs/overview.md#opt-in-erc-7579-modularity-glaux7579adapter)).
- **Built to last across decades: post-quantum readiness and holder-controlled upgrades.** Hybrid accounts check one storage word (`STATE_SLOT`) and pay zero post-quantum gas until two current `SLH-DSA-SHA2-128s` reserve keys (`m >= 2`) authorize chain-agnostic `MIGRA`—permanently retiring classical curves—or authorize a code-hash-pinned core replacement (`SEL_UPGRADE`) at the same address with a single bounded forwarding hop, so your account is never trapped in rigid legacy scaffolding as hardware and cryptography evolve ([Reserve and migration](docs/spec/spec-part-02.md#61-reserve-at-creation), [Core upgrade channel](docs/overview.md#core-upgrade-channel)).

## One account, every custody profile

Because the same contract supports any combination of device types in `2-of-3`, `2-of-4`, or `n = 0` PQ-only configurations, it adapts from effortless daily mobile use to an offline zero-seed cold vault or a cypherpunk hardware-wallet multisig. Specific commercial devices, prompt counts, and WebAuthn `rpId` domain survival remain unverified ([Custody profiles](docs/client-guidance.md#custody-profiles)).

| Custody profile | Example devices | What you get | Key boundaries |
|---|---|---|---|
| **Everyday mobile + independent exit (`2-of-4`)** | `A`: phone secure element + `B`: synced passkey for daily use; `C`: hardware wallet + `D`: roaming FIDO2 security key stored offline. | Smooth daily access without a vendor cosigner; if your phone, cloud account, and original wallet app all vanish, `C+D` replace `A+B` at the same address. Pair with `GlauxClassicalPolicyModule` for daily caps, delays, and freeze. | If one unlocked phone or sync account can trigger both `A` and `B`, they form a **single compromise domain** (covering loss, not unlocked-phone theft, since core keys retain full authority). |
| **Zero-seed offline FIDO2 vault (`2-of-3` or `2-of-4`)** | Three or four roaming FIDO2 security keys (such as YubiKeys) stored offline in separate locations. | No paper seed phrases, no split backups; losing or exposing one key neither moves nor locks funds. | WebAuthn binds credentials to an `rpId`, requires user presence/verification, blind-signs without showing full calldata, and needs separate `SLH-DSA` keys for a PQ reserve. |
| **Cypherpunk / hardware-wallet or mixed quorum (`2-of-3` or `2-of-4`)** | Three or four hardware wallets with independent seeds, or two hardware wallets + two security keys. | Readable role-specific EIP-712 fields (`GlauxSpendVote`, `GlauxConfigVote`); losing one device never requires touching its seed backup. | Each hardware wallet retains its internal seed; chainless EIP-712 display on commercial hardware is unverified and call batches appear as `callsHash`. |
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

Constructors check dependency code hashes (`CHECKS_HASH`, `COLD_HASH`, `P256_SOFT_HASH` and `SLH_VERIFIER_HASH`). The [release record](CHANGELOG.md) reports identical Prague and Osaka bytecode for all 28 entries in [`codehash.lock`](codehash.lock), including the optional contracts. [Frozen core evidence](docs/evidence.md#v060-pre-canonical-candidate)

| Contract | Role |
|---|---|
| `GlauxAccount` | The clone delegates to this immutable implementation. It handles classical spending, `pqSpend`, ERC-4337 and ERC-1271. It guards module calls, enforces revocation and intercepts `SEL_UPGRADE` ([Specification §5.10](docs/spec/spec-part-02.md#510-dispatch-and-standard-interfaces)). |
| `GlauxCold` | Immutable cold runtime reached by fixed `DELEGATECALL`. Serves classical configuration changes (including `OP_SET_MODULE = 5`), `SEL_PUBLISH`, reserve certificates (`pqCert`), `MIGRA`, post-quantum module changes (`SEL_PQ_MODULE`), staged `updateAndSpend`, classical and `n = 0` PQ birth proofs, and both upgrade tags ([Specification §5.1](docs/spec/spec-part-02.md#51-components-and-addresses)). |
| `GlauxChecks` | Stateless verification contract reached via `STATICCALL`. Evaluates grammar, digests, openings, quorum predicates, upgrade authorization, and scheme classification, hosts the SLH-DSA driver, and serves the static ERC-1271 relay ([Specification §5.6](docs/spec/spec-part-02.md#56-compact-calldata-format)). |
| Account clone | EIP-1167-derived minimal proxy deployed at the holder's `CREATE2` address. Returns immediately on empty calldata so 2,300-gas transfers succeed, and delegates all other calls to `GlauxAccount` ([Specification §5.1](docs/spec/spec-part-02.md#51-components-and-addresses), [§5.9](docs/spec/spec-part-02.md#59-receiving-assets)). |
| `GlauxEntry` | Stateless, permissionless entry contract. Deploys the clone if absent, initializes it with creation proofs (hybrid or `n = 0` PQ-only), and forwards the first outgoing operation atomically in one transaction. Serves as the ERC-4337 factory and is verified against ERC-6492 flows locally (`test/entry/GlauxErc6492E2E.t.sol`). Third-party verifiers on public networks remain unverified ([Specification §5.1](docs/spec/spec-part-02.md#51-components-and-addresses), [§5.8](docs/spec/spec-part-02.md#58-atomic-creation-with-full-proofs), [§7.3](docs/spec/spec-part-03.md#73-message-signatures)). |
| `P256Verifier` (`P256SoftVerifier` in the specification) | The core uses this pinned MIT software fallback only if the P-256 precompile (`0x100`, EIP-7951 / RIP-7212) rejects the signature and fails a two-vector probe. The probe expects acceptance of a known valid vector and rejection of a modified digest ([Specification §5.1](docs/spec/spec-part-02.md#51-components-and-addresses), [§5.2](docs/spec/spec-part-02.md#52-key-types)). |
| `GlauxSlhVerifier` | Stateless verifier for Pure SLH-DSA-SHA2-128s (FIPS 205, empty context, 32-byte digest), relying only on the SHA-256 precompile ([Specification §5.1](docs/spec/spec-part-02.md#51-components-and-addresses), [§6.1](docs/spec/spec-part-02.md#61-reserve-at-creation)). |

### Opt-in contracts in v0.9.0

All contracts below are unaudited, off by default and outside the six-contract deployment manifest. The local suite in `src/modules/` is pinned with `canonical: false` and needs separate qualification. [Module evidence](docs/evidence.md#v090-module-and-client-evidence)

| Contract | Role and limits |
|---|---|
| `Glaux7579Adapter` `1.1.0` | ERC-7579 adapter for validators, executors and hooks. Only aggregators authorized through `setAggregator` can participate. `uninstallModule` calls the submodule's `onUninstall`. `forceUninstallModule` skips that callback. [ERC-7579 interop](docs/erc7579-interop.md) |
| `FalconSessionValidator` | Validator inside the adapter for bounded Falcon-512 sessions. It requires a separate verifier. |
| `GlauxClassicalPolicyModule` | Before `MIGRA`, caps immediate spending per asset and counterparty over a rolling 24 hours. Approvals must start from zero and count against the cap until a full day after revocation. Larger transfers can queue for 1 hour to 30 days. An optional guardian can freeze module spending (`emergencyFreeze`) or cancel a queued transfer. Two classical keys can still spend through the core. |
| `GlauxPqDailyModule` | In `MODE_PQ`, checks EIP-712 daily authorizations with per-operation limits and fixed-period token and fee caps. [Daily spending](docs/pq-daily-aggregation.md) |
| `GlauxPqPolicyModule` | In `MODE_PQ`, applies rolling 24-hour spending and fee limits, a delay queue for allowlisted transfers and an emergency freeze. Only the reserve can lift the freeze within the same module epoch. |
| `StarkBatchAggregator` | Experimental EntryPoint v0.7 `IAggregator`. Checks batch membership against a registered root and relies on an external proof verifier. [Batch design](docs/pq-stark-aggregator-spec.md) |
| `GlauxStarkDailyValidator` | ERC-7579 validator that checks the operation's signer IDs against the account's enrolled keys and threshold before returning the pinned aggregator. |
| `TransparentFriBatchVerifier` | **Experimental. Anyone can prove an arbitrary header.** Checks Goldilocks FRI proximity and boundary openings with configurable proof-of-work grinding. It cannot authenticate `SLH-DSA` signatures and must never authorize spending on its own. |
| `GlauxKeystoreAnchor` | Records ordered L1 checkpoints for reserve rotations and migration. Two current `SLH-DSA` keys authorize each step. [Keystore proofs](docs/l1-l2-keystore-proofs.md) |
| `GlauxL2KeystoreAdapter` | Advances an L2 mirror with account and storage Merkle Patricia proofs against a finalized L1 root supplied by a separate oracle. A proof covers one block. A newer checkpoint may exist. |
| `GlauxPqAccountFactsLens`, `GlauxPqAccountFactsShim`, `GlauxPqAccountFactsAdapter` | A standalone reader, single-account shim and ERC-7579 fallback handler expose core mode and reserve information under the proposed [`IPostQuantumAccount` interface](https://github.com/ethereum/ERCs/pull/2327). Installed modules need separate checks. |

**Spending controls in `v0.9.0`.** All three spending modules bind gas fields and ERC-4337 paymaster data to the signature. For supported token calls they accept an empty successful return or a single 32-byte word equal to one (`SafeERC20`-style handling for tokens such as USDT). Both policy modules isolate fees for freezes and cancellations from ordinary spending fees. The classical policy uses `EMERGENCY_FEE_RING_TAG` for that budget.

**Reserve updates.** Deliver signed certificates in root order, 1–4 per `pqCert` call or 0–4 at the start of `MIGRA`. A reserve with three or four independent keys can lose one and still authorize migration or an upgrade. [Reserve rules](docs/spec/spec-part-02.md#62-reserve-vector-and-epoch)

**Activation and revocation.** Two classical votes can set a module with `OP_SET_MODULE = 5` through standalone `config` only. `updateAndSpend` rejects it. Post-quantum authorization can select a module at `n = 0` creation, during `MIGRA` or via `SEL_PQ_MODULE`. Compatibility with specific third-party modules remains unverified. The core rejects EIP-7702 delegation targets (`0xef0100`). A fresh `initPolicyHash` isolates a new adapter activation on the base core. An upgraded copy preserves `INIT_POLICY_SLOT` and relies on epoch rotation. [Module lifecycle](docs/overview.md#opt-in-erc-7579-modularity-glaux7579adapter)

**Verification limits.** No STARK verifier, proof program or parameter set is qualified. The [reference prover](scripts/stark/fri_batch_prover.py) and [gas benchmark](scripts/stark/benchmark_fri_params.py) cover the FRI experiment. The repository includes no audited production STARK or Falcon verifier. [CompactModule v2](https://github.com/glaux-eth/pq-compact-module) is a separate, experimental Falcon-512 module for daily `MODE_PQ` spending via ERC-4337 v0.7 with optional paymasters. Local tests here use mocks and fixtures for its interface.

**Wallet integration.** [`@glaux-eth/sdk` `0.9.0`](docs/sdk.md) includes `GlauxVault` for account creation and multichain catch-up, `preflightGuards`, `sponsoredSweep`, `auditPasskeyRpIds` and the Node `FileJournalStore`. Its only runtime dependencies are `@noble/curves` and `@noble/hashes`. The [release record](CHANGELOG.md) lists 1,043 SDK tests across 70 suites.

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
- **Single-holder threat model and correlated or third-party keys.** The core security analysis assumes one holder controls the key seats. Two keys usable from one unlocked device or one sync account form a single compromise domain: someone who gains access to it can sign with both. The specification binds each vote to its key slot. Whether two signatures establish independent control when keys are related or supplied by someone else remains open ([Specification §3](docs/spec/spec-part-01.md#3-assumptions), [§5.7](docs/spec/spec-part-02.md#57-signature-domains), [§10.1](docs/spec/spec-part-04.md#101-assets-and-adversaries)–[§10.2](docs/spec/spec-part-04.md#102-guarantees)).
- **Nonce-less ERC-1271 messages.** Signed ERC-1271 messages leave no on-chain nonce trace. Before expiry and `MIGRA`, the votes verify with a current opening whenever both signing slots hold their signed indices and typed key hashes; restoring those slots can make the same votes valid again. Changing an unrelated seat, the salt, or the reserve invalidates only the serialized opening, which a holder can rebuild using the original signer key preimages and configuration events ([Specification §7.3](docs/spec/spec-part-03.md#73-message-signatures)).

## Build and verify

With the toolchain installed, `src/` builds offline using only sources under `src/`. A full checkout setup also fetches and verifies the pinned `account-abstraction` dependency for tests and installs the locked Python packages. The documented toolchain pins Foundry `1.7.1`, `solc 0.8.28` for the glaux contracts (`solc 0.8.21` for the vendored software P-256 verifier), and Python `3.12`, with canonical contract settings using the legacy compiler pipeline, EVM target `prague`, optimizer enabled with `10,000` runs, and `bytecode_hash = "none"` ([Specification §5.1](docs/spec/spec-part-02.md#51-components-and-addresses)). Deployed bytecode is reproducible from source alone, and a code-hash lock fails CI on unrecorded bytecode changes ([Specification §5.1](docs/spec/spec-part-02.md#51-components-and-addresses)).

To verify a counterfactual glaux address and all its classical and `SLH-DSA` birth proofs completely offline before sending funds, run the zero-dependency verifier:

```bash
python3 -I -S scripts/tools/verify_address.py --proofs all \
  --init-hash "$GLAUX_INIT_HASH" birth-artifact.json
```

Set `GLAUX_INIT_HASH` to the independently verified clone initcode hash for the target deployment.

Follow [BUILDING.md](BUILDING.md) to build and test a clean checkout. The [CI workflow](.github/workflows/ci.yml) records the automated checks, including [`.github/tools/check_docs_consistency.py`](.github/tools/check_docs_consistency.py) for status versions, links, anchors, factual regressions, and internal-leak boundaries. Note that the main CI test steps for `v0.9.0` exclude 540 Solidity test methods on Prague and 615 on Osaka (including 132 `PqbProps` negative mutation tests / 3,262 cases, whose former fixture-address collision is resolved locally but which stay excluded because the PQB corpus is untracked, 13 `-vvv` trace tests, of which the 2 return-guard tests run in a dedicated `-vvv` step, and the Solidity-to-oracle parity writer). CI also checks `CHECKS_HASH` with `check_checks_hash.py --pre-canonical`, Prague/Osaka bytecode identity against `codehash.lock`, and strict Osaka EIP-170 sizes (`test/size/GlauxSize.t.sol`), scans the tracked tree with `tree_scan.py`, and scans the tracked release tree with `gitleaks` (in addition to fixture checks). See [CONTRIBUTING.md](CONTRIBUTING.md) for contribution requirements.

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
- [docs/threat-model.md](docs/threat-model.md) — assets, adversaries, guarantees, declared limits, and open proof obligations.
- [docs/client-guidance.md](docs/client-guidance.md) — safeguards, optional Independent Exit Profile, recovery descriptor, opt-in ERC-7579, `n = 0` PQ birth, offline address verification, and operational rules for wallets integrating glaux.
- [docs/sdk.md](docs/sdk.md) — technical reference for the TypeScript client SDK `@glaux-eth/sdk` (`0.9.0`, [`sdk/`](sdk/README.md)).
- [docs/pq-daily-aggregation.md](docs/pq-daily-aggregation.md) — stateless post-quantum daily authorization with the opt-in `GlauxPqDailyModule` and `GlauxPqPolicyModule`.
- [docs/pq-stark-aggregator-spec.md](docs/pq-stark-aggregator-spec.md) — experimental batch aggregation with `StarkBatchAggregator` and the limits of FRI verification.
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

- `forge-std` (tests) is MIT or Apache-2.0. `p256-verifier` is MIT and is compiled for tests and optional deployment as `P256SoftVerifier`. The [licence inventory](docs/licences.md) lists the MIT dependency used only through `account-abstraction` in tests.
- `account-abstraction` `v0.7.0` is excluded from the committed release tree. CI fetches and verifies it for tests only. Its package-root licence is GPL-3.0, and sources used in tests carry GPL-3.0, GPL-3.0-only, and LGPL-3.0-only identifiers.
- Python tooling: `eth-account`, `web3`, `eth-abi`, `eth-utils`, `pytest`, `ruff` (MIT); `cryptography` (Apache-2.0 or BSD-3-Clause); external Solidity compilers are GPL-3.0, and transitive Python licences (`certifi` MPL-2.0, `typing-extensions`/`bitarray`/`aiohappyeyeballs` PSF-2.0, `regex` Apache-2.0 and CNRI-Python, `pycryptodome` BSD and Public Domain, `cffi` MIT-0) are detailed in [docs/licences.md](docs/licences.md).
- Two test-only exceptions apply: the NIST ACVP test vectors (used to test the SLH-DSA verifier, [Specification §11.3-bis](docs/spec/spec-part-04.md#113-bis-reserve-and-wrapper-qualification)) and the Unlicense file in `account-abstraction`.

No patent review has been performed; this is not legal advice.

## Contributing

The repository is [`github.com/glaux-eth/glaux`](https://github.com/glaux-eth/glaux), with initial release `v0.1.0` and current reference release `v0.9.0` (frozen `v0.6.0` core contract baseline, expanded opt-in `src/modules/`). Contributions are welcome through [issues](https://github.com/glaux-eth/glaux/issues) and [pull requests](https://github.com/glaux-eth/glaux/pulls); pull requests are reviewed and merged by the repository owner. See [CONTRIBUTING.md](CONTRIBUTING.md) for repository constraints and [SECURITY.md](SECURITY.md) for vulnerability reporting.

## Contact

[glaux-eth@protonmail.com](mailto:glaux-eth@protonmail.com)

---

Author: Samuele Martinalli ([@bernalli](https://github.com/bernalli))

Gemini, OpenCode, Claude, and Codex assisted with implementation and review.
