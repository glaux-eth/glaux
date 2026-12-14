# glaux

[![ci](https://github.com/glaux-eth/glaux/actions/workflows/ci.yml/badge.svg)](https://github.com/glaux-eth/glaux/actions/workflows/ci.yml)
[![Licence: MIT](https://img.shields.io/badge/Licence-MIT-blue.svg)](docs/licences.md)

glaux is a **personal self-custody smart account** for Ethereum and compatible EVM networks. A holder can spread keys across separate devices, replace a lost or stolen key at the same address without a provider, and evolve the account as hardware and cryptography change.

- **Hybrid (`n = 3` or `4`, `m = 0..4`).** Any two of three or four equal classical keys authorize a built-in spend. Two usable post-quantum reserve keys can retire classical signing with `MIGRA` at the same address.
- **Post-quantum from creation (`n = 0`, `m = 2..4`).** Starts with two to four `SLH-DSA-SHA2-128s` keys and zero classical exposure from block 0.

Neither model requires a master seed phrase (individual signers can still have seeds). glaux does not target teams, DAOs, or enterprise multi-party treasuries.

## Status

**Unaudited reference implementation.** Release `v0.9.0` (2026-12-14) is an unbroadcast candidate for the local test bench only. The core contracts, their runtime and initcode hashes in `codehash.lock`, and constructor pins and deterministic addresses in `deploy/glaux-k1-testnet-candidate.json` remain frozen at the unaudited `v0.6.0` (`d7dfcb46`) baseline. The opt-in `src/modules/` suite is expanded for `v0.9.0` and locked with `canonical: false`. The raw candidate manifest has `canonical: false` and omits `chains`. The SDK normalizes it to `chains: {}`. The 2026-12-10 broadcasts on Arbitrum Sepolia, Base Sepolia, and Ethereum Sepolia deployed `v0.4.0`. Do not use the candidate to hold real funds. Per-network qualification, real-device verification, live bundler acceptance, and an external security audit remain open.

Formal quantum random oracle model (QROM) analysis remains open. [Post-quantum design](docs/post-quantum.md)

- **Candidate protocol.** The immutable core supports hybrid 3-or-4-key birth with dormant `SLH-DSA` reserve and `MIGRA`, native `100% PQ-only` birth (`n = 0`) with an optional address-committed module for daily PQ spending, opt-in ERC-7579 modularity (`OP_SET_MODULE = 5` / `SEL_PQ_MODULE` via external singleton `Glaux7579Adapter`, OFF by default) guarded by the 8-slot `_moduleFrameFault` check and `O(1)` `INIT_POLICY_SLOT`-bound kill-switch, user-authorized PQ-only core replacement (`SEL_UPGRADE`), the static ERC-1271 relay, and the PQ mode discovery interface. [Specification](docs/spec/README.md)
- **Candidate pins and sizes.** The runtime and initcode hashes belong in [`codehash.lock`](codehash.lock), and the constructor pins (`CHECKS_HASH`, `COLD_HASH`, `P256_SOFT_HASH`, `SLH_VERIFIER_HASH`) and deterministic addresses belong in the [candidate manifest](deploy/glaux-k1-testnet-candidate.json). The [v0.6.0 evidence record](docs/evidence.md#v060-pre-canonical-candidate) tracks the release freeze.
- **Historical Sepolia deployment.** The 2026-12-10 `v0.4.0` broadcasts completed the earlier candidate DAG. The [deployment record](docs/evidence.md#public-testnet-candidate-deployment-canonical-false) preserves the receipts and probe results.

## Why glaux

A seed phrase puts spending power and backup into one secret. A backup can restore a lost key, but it cannot revoke a stolen copy. Splitting and duplicating backups across locations—repeated across the several wallets an active holder maintains—turns security into operational friction and pushes holders toward custodians or single-copy shortcuts. Many seedless smart accounts ease daily use by reintroducing a single spending key or a provider cosigner whose disappearance can block recovery.

glaux separates convenience from lock-in across three design choices:

- **No single secret and no vendor gate.** A hybrid account uses three or four equal keys; any two spend or replace a lost or compromised key at the same address, with no administrator, server, or third-party recovery approval. What the holder keeps off device is public recovery data (the account address or `BirthSegment`), not a secret backup.
- **Multi-device freedom (`2-of-3` or `2-of-4`).** The four closed classical key kinds combine in any mix. Their intended device classes are a phone secure element (`P256_RAW`), a synced passkey or roaming FIDO2 security key (`P256_WEBAUTHN`), a client-managed software key (`SECP256K1_RAW`), and a software or hardware wallet (`SECP256K1_EIP712`); compatibility of specific products is not yet verified. Adding or enrolling a fourth key lets a holder pair daily convenience (`A+B`) with an independent exit pair (`C+D`) kept off the phone and its cloud account.
- **Built to evolve, not frozen in one rigid scaffold.** Unlike seed-only EOAs locked into one curve and one static signing model, glaux combines an immutable core with opt-in modularity (`Glaux7579Adapter` and policy modules, OFF by default, bounded by an 8-slot core guard and `O(1)` kill-switch), chain-agnostic post-quantum migration (`MIGRA`), and holder-authorized core replacement (`SEL_UPGRADE`) at the same deterministic address. `MIGRA` and `SEL_UPGRADE` each require two usable `SLH-DSA` reserve keys ([docs/overview.md](docs/overview.md)).

## Why a fourth key matters

A holder can register three or four classical keys at creation. Adding a fourth later requires two current votes and proof that the new key can sign. [Specification §1.2](docs/spec/spec-part-01.md#12-requirements)

Suppose a phone can use both a device key and a synced passkey (`A+B`). Losing both leaves just one key in a three-key account. With four keys, the holder can keep `C+D` outside the phone and sync account. Those two can replace the lost pair.

If one unlocked phone or sync account can use both daily keys, they form a **single compromise domain**. Anyone who controls both can spend or replace keys before the holder acts.

```mermaid
flowchart TD
  subgraph Daily["Everyday access pattern (correlated domain if on one unlocked device/sync account)"]
    A["A: device-bound phone key"]
    B["B: synchronized passkey"]
  end
  subgraph Exit["Independent exit pattern"]
    C["C: independent signer"]
    D["D: independent signer"]
  end
  A --> G["Any 2 of 4 equal classical keys"]
  B --> G
  C --> G
  D --> G
  G --> W["Same account address"]
```

*All six pairs have equal authority. [Custody profiles](docs/client-guidance.md#custody-profiles) show how key placement affects recovery.*

## Core properties

- **Two keys to sign, three or four classical seats (or `n = 0` PQ-only from birth).** Any two distinct classical keys can spend or change classical keys. Register three or four classical keys at creation, add a fourth seat later with `ADD` (two current votes plus an incoming possession proof), or remove slot 3 with `REMOVE`. Alternatively, create a native `n = 0` PQ-only account with zero classical keys and an optional address-committed daily PQ module. There is no root key or mandatory waiting period in the core ([Specification §1.2](docs/spec/spec-part-01.md#12-requirements), [§5.2](docs/spec/spec-part-02.md#52-key-types), [§5.6](docs/spec/spec-part-02.md#56-compact-calldata-format), [§7.4](docs/spec/spec-part-03.md#74-key-replacement-and-deferred-delivery), [§7.6](docs/spec/spec-part-03.md#76-fourth-key-addition-and-removal)).
- **Opt-in ERC-7579 modularity with an 8-slot guard and `O(1)` kill-switch.** A holder can activate `Glaux7579Adapter` with two classical votes (`OP_SET_MODULE = 5`, delivered only through standalone `config`, never inside `updateAndSpend`) or with post-quantum authorization at `n = 0` birth, during `MIGRA`, or via `SEL_PQ_MODULE`. The adapter manages validators, executors, and hooks. Compatibility with specific third-party modules remains unverified. Under the candidate core, the 8-slot return guard (`_moduleFrameFault`) reverts unauthorized changes to protected core state. A delegated policy or signature module cannot take over core ownership, disable the quorum’s native spending or recovery, or defeat its `O(1)` kill-switch by changing protected core state. An active delegated module can still move account funds until a quorum-signed revocation or epoch rotation takes effect on that network. A fresh `initPolicyHash` on the base core isolates the next adapter activation from state pre-written for its epoch. On a copy with a replacement core (`UPGRADED`), revocation relies on epoch rotation because `INIT_POLICY_SLOT` is preserved. [Specification §5.10](docs/spec/spec-part-02.md#510-dispatch-and-standard-interfaces)
- **Deterministic `CREATE2` clones, not EIP-7702 root authority.** Delegating an EOA via EIP-7702 preserves the underlying single ECDSA private key (and quantum-vulnerable `secp256k1` root), which can unilaterally bypass any smart-account policy or overwrite the delegation. glaux accounts are 52-byte EIP-1167-derived minimal proxy clones whose `CREATE2` address derives from the creation configuration commitment with a zero creation salt—with zero single-ECDSA root key—and the core refuses EIP-7702 delegation designators (`0xef0100`) as module targets ([Specification §5.1](docs/spec/spec-part-02.md#51-components-and-addresses), [§5.3](docs/spec/spec-part-02.md#53-configuration-commitment), [§5.10](docs/spec/spec-part-02.md#510-dispatch-and-standard-interfaces)).
- **Free choice of hardware across four closed classical key types.** Each classical slot holds one of four key types — raw P-256, WebAuthn P-256 (requiring user presence and user verification), raw secp256k1 (EIP-2098), or secp256k1 with a chain-agnostic EIP-712 envelope — in any combination, including all keys of one type ([Specification §5.2](docs/spec/spec-part-02.md#52-key-types)). P-256 verifies through precompile `0x100` (EIP-7951 / RIP-7212) with a deterministic software fallback; compatibility of specific commercial devices and wallets is not yet verified, and no specification path adds a new classical key type to an existing account ([Specification §5.2](docs/spec/spec-part-02.md#52-key-types), [§9](docs/spec/spec-part-03.md#9-device-compatibility)).
- **One address, signed-once key changes (immediate or deferred), and offline address verification.** Classical key changes carry no chain ID and no expiry. Clients can deliver a classical change immediately (`config`) or keep it for a later spend (`updateAndSpend` for 1–255 ordered classical blocks followed by a spend signed for the resulting configuration). Deliver reserve certificates in root order, 1–4 per `pqCert` call or 0–4 at the start of `MIGRA`. Revocation takes effect per network only when delivered there; old keys remain valid on lagging networks until updates arrive ([Specification §5.7](docs/spec/spec-part-02.md#57-signature-domains), [§7.4](docs/spec/spec-part-03.md#74-key-replacement-and-deferred-delivery)). Before funding any counterfactual glaux address, anyone can verify the `CREATE2` address and every birth proof (classical and `SLH-DSA`) offline with zero third-party dependencies using `python3 -I -S scripts/tools/verify_address.py --proofs all`.
- **No administrator, no server, and qualified recovery.** No contract has an owner, administrator function, or global pause switch ([Specification §5.1](docs/spec/spec-part-02.md#51-components-and-addresses)). Any submitter — relayer, ERC-4337 bundler, or another account of the holder — can send transactions, and the account itself can bear the gas cost from its own native balance on that network through the ERC-4337 EntryPoint (unless a paymaster pays) or via a refund call in a native batch, with no cross-network gas payment ([Specification §7.1](docs/spec/spec-part-03.md#71-native-spending), [§7.2](docs/spec/spec-part-03.md#72-erc-4337-spending)). Given the account address or its creation data (`BirthSegment`), recovery rebuilds published configuration and post-quantum state from on-chain events and transaction calldata with two usable keys, without the original wallet app or a project server ([Specification §7.9](docs/spec/spec-part-03.md#79-recovery)).
- **Hybrid post-quantum readiness and native `100% PQ-only` birth (`n = 0`).** Up to four SLH-DSA-SHA2-128s fingerprints (FIPS 205) commit into the address at creation with on-chain possession proofs ([Specification §5.3](docs/spec/spec-part-02.md#53-configuration-commitment), [§5.8](docs/spec/spec-part-02.md#58-atomic-creation-with-full-proofs), [§6.1](docs/spec/spec-part-02.md#61-reserve-at-creation)). On hybrid accounts, everyday spending verifies only classical signatures until two distinct current SLH-DSA reserve keys authorize `MIGRA` (permanently disabling classical paths without `ecrecover` or P-256). On native `n = 0` PQ-only accounts, the account starts in `MODE_PQ` from block 0 with zero classical keys and can optionally commit an initial daily PQ module directly in the `CREATE2` address, while retaining built-in two-key SLH-DSA spending and PQ-only core replacement (`SEL_UPGRADE`) ([Specification §6.2](docs/spec/spec-part-02.md#62-reserve-vector-and-epoch)–[§6.5](docs/spec/spec-part-02.md#65-spending-after-migra), [§8](docs/spec/spec-part-03.md#8-code-upgrades)).

## Architecture at a glance

In the canonical deployment design, every shared component deploys via `CREATE2` through the deterministic deployment proxy with fixed published salts, reproducible bytecode, and constructor code-hash checks ([Specification §5.1](docs/spec/spec-part-02.md#51-components-and-addresses)). Canonical salts and deployment literals are not published yet; they are produced only by the post-audit canonical ceremony. On the current tree, constructor code-hash pins bind the deterministic NICK `CREATE2` addresses of a testnet-qualification candidate (salts `keccak256("glaux/deploy/v1/" || role)`, manifest `deploy/glaux-k1-testnet-candidate.json`, `codehash.lock` records `canonical: false`); this is not a canonical deployment. The `GlauxAccount`, `GlauxCold`, and `GlauxChecks` constructors also pin the software P-256 verifier by `P256_SOFT_HASH`, and the `GlauxChecks` constructor pins the SLH-DSA verifier by `SLH_VERIFIER_HASH`.

| Contract | Role |
|---|---|
| `GlauxAccount` | Immutable implementation reached by clone `DELEGATECALL`. Handles spending, account interfaces, optional module dispatch with the 8-slot core frame guard (`_moduleFrameFault`), `INIT_POLICY_SLOT`-bound epoch kill-switch enforcement, and `SEL_UPGRADE` interception ([Specification §5.10](docs/spec/spec-part-02.md#510-dispatch-and-standard-interfaces)). |
| `GlauxCold` | Immutable cold runtime reached by fixed `DELEGATECALL`. Serves classical configuration changes (including `OP_SET_MODULE = 5`), `SEL_PUBLISH`, certificates, `MIGRA`, post-quantum module changes (`SEL_PQ_MODULE`), staged `updateAndSpend`, classical and `n = 0` PQ birth proofs, and both upgrade tags ([Specification §5.1](docs/spec/spec-part-02.md#51-components-and-addresses)). |
| `GlauxChecks` | Stateless verification contract reached via `STATICCALL`. Evaluates grammar, digests, openings, quorum predicates, upgrade authorization, and scheme classification, hosts the SLH-DSA driver, and serves the static ERC-1271 relay ([Specification §5.6](docs/spec/spec-part-02.md#56-compact-calldata-format)). |
| Account clone | 52-byte EIP-1167-derived minimal proxy deployed at the user's `CREATE2` address. Returns immediately on empty calldata so 2,300-gas transfers succeed, and delegates all other calls to `GlauxAccount` ([Specification §5.1](docs/spec/spec-part-02.md#51-components-and-addresses), [§5.9](docs/spec/spec-part-02.md#59-receiving-assets)). |
| `GlauxEntry` | Stateless, permissionless entry contract. Deploys the clone if absent, initializes it with creation proofs (hybrid or `n = 0` PQ-only), and forwards the first outgoing operation atomically in one transaction. Serves as the ERC-4337 factory and is verified against ERC-6492 flows locally (`test/entry/GlauxErc6492E2E.t.sol`; external verifiers on public networks remain unverified) ([Specification §5.1](docs/spec/spec-part-02.md#51-components-and-addresses), [§5.8](docs/spec/spec-part-02.md#58-atomic-creation-with-full-proofs), [§7.3](docs/spec/spec-part-03.md#73-message-signatures)). |
| `P256SoftVerifier` | Vendored MIT software P-256 verifier pinned by `P256_SOFT_HASH` and called only when precompile `0x100` rejects a signature and fails the two-vector presence probe (known valid vector accepted and bit-flipped digest rejected) ([Specification §5.1](docs/spec/spec-part-02.md#51-components-and-addresses), [§5.2](docs/spec/spec-part-02.md#52-key-types)). |
| `GlauxSlhVerifier` | Stateless verifier for Pure SLH-DSA-SHA2-128s (FIPS 205, empty context, 32-byte digest), relying only on the SHA-256 precompile ([Specification §5.1](docs/spec/spec-part-02.md#51-components-and-addresses), [§6.1](docs/spec/spec-part-02.md#61-reserve-at-creation)). |
| `Glaux7579Adapter` *(optional)* | ERC-7579 singleton adapter (`1.1.0`) for validators, executors, and hooks. It accepts an ERC-4337 aggregator only after the account authorizes it with `setAggregator`. Its code is pinned in `codehash.lock` alongside `FalconSessionValidator`. It sits outside the six-node core deployment manifest and requires separate qualification. |
| `StarkBatchAggregator`, `GlauxPqDailyModule`, `GlauxPqPolicyModule` *(optional)* | Opt-in post-quantum daily modules in `src/modules/`, added in `v0.8.0`. The aggregator is an EntryPoint v0.7 `IAggregator` for transparent STARK batches. The daily module enforces gas-bound EIP-712 authorizations with fixed-period token and fee caps. The policy module adds rolling 24-hour spending and fee limits, a delay queue for allowlisted transfers, and an emergency freeze that only the reserve can lift within the same module epoch. All three are pinned in `codehash.lock` (`canonical: false`), sit outside the core manifest, and require separate audit and qualification. [Daily aggregation](docs/pq-daily-aggregation.md), [STARK aggregator](docs/pq-stark-aggregator-spec.md) |
| [`CompactModule v2`](https://github.com/glaux-eth/pq-compact-module) *(external companion)* | Experimental, unaudited Falcon-512 singleton (off by default) for daily post-quantum spending via ERC-4337 v0.7, with optional paymasters. Lives in the separate [`glaux-eth/pq-compact-module`](https://github.com/glaux-eth/pq-compact-module) repository; local tests here exercise the module interface with mocks and fixtures. |

The [v0.9.0 additions](docs/overview.md#opt-in-contracts-in-v090) cover pre-`MIGRA` spending policies, L1→L2 keystore proofs, daily batch validation, experimental FRI verification and post-quantum account facts.

The opt-in modules use external verifier interfaces `IStarkBatchVerifier`, `IDailyPqVerifier` and `IPqPolicyVerifier`. This repository includes no audited production STARK or Falcon verifier.

For the full mechanism catalogue, guarantees, limits, and prior-art classification, see [docs/primitives.md](docs/primitives.md). For the architectural walkthrough, see [docs/overview.md](docs/overview.md).

## Use cases and custody profiles

Because the core enforces `2-of-3` or `2-of-4` equal seats across four classical key kinds—or `2-of-2..4` `SLH-DSA` keys on native `n = 0` accounts—the same immutable contract adapts to different personal setups. Every built-in core spend requires two signatures. Physical device compatibility and prompt counts remain unverified. Every `kind 2` credential binds to a WebAuthn `rpId`, and its use after the original domain disappears is unverified ([custody profiles](docs/client-guidance.md#custody-profiles)).

| Custody profile | Example devices and seats | What it gives | Stated limits |
|---|---|---|---|
| **Everyday phone + independent exit (`2-of-4`)** | `A`: phone secure element (`kind 1`) + `B`: synced passkey (`kind 2`) for daily use; `C` + `D`: separate hardware wallet (`kind 4`) and FIDO2 security key (`kind 2`) stored elsewhere. | Daily phone convenience with no provider cosigner; `C+D` can replace `A+B` on each network if the phone and cloud account are lost. | `A+B` usable from one unlocked phone or sync account form a **single compromise domain** (covers loss, not an unlocked-phone compromise). |
| **Zero-seed FIDO2 hardware vault (`2-of-3` or `2-of-4`)** | Three or four separate roaming FIDO2 security keys (`kind 2`) kept offline in different locations. | Zero paper seed phrases or shard backups; one lost or stolen key can neither spend nor lock funds. | Credentials bind to a WebAuthn `rpId`; security keys do not display full calldata, require `UV`, and cannot hold `SLH-DSA` reserve keys today (no `MIGRA`/`SEL_UPGRADE` while `m < 2`). |
| **Hardware-wallet / mixed quorum (`2-of-3` or `2-of-4`)** | Three or four hardware wallets (`kind 4`) with separate seeds, or two hardware wallets (`kind 4`) + two FIDO2 security keys (`kind 2`). | Readable chain-agnostic EIP-712 fields intended for device displays; losing one device does not require touching its seed backup. | Each hardware wallet retains its own seed; chainless EIP-712 display is unverified on commercial devices; the call batch appears only as `callsHash`; separate offline `SLH-DSA` keys are needed for `m >= 2`. |
| **Native `100% PQ-only` vault (`n = 0`, `m = 2..4`)** | Zero classical seats; two to four `SLH-DSA-SHA2-128s` reserve keys (`m >= 3` recommended), with optional `MODE_PQ` daily/policy module. | Zero classical curve exposure from block 0; two-key built-in `pqSpend` and core replacement without `MIGRA`. | Native creation uses `GlauxEntry` (not ERC-4337 mempool) and emits no `Discover` log; address or `BirthSegment` must be retained; QROM analysis remains open. |

- **Recovery after losing the wallet app.** Another client can use the account address or `BirthSegment`, signed history and a usable pair to restore control. The [recovery walkthrough](docs/recovery-walkthrough.md) covers an untouched network and the gas needed there.
- **Wallet integration.** A client can [verify the address and creation proofs offline](docs/client-guidance.md#14-verify-counterfactual-addresses-and-all-birth-proofs-offline-before-funding). [ERC-7579](docs/overview.md#opt-in-erc-7579-modularity-glaux7579adapter) is off by default. An enabled module can move funds under its own rules.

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
- **Minimal core with opt-in external policy modules.** The immutable core enforces no on-chain roles, spending limits, waiting periods, L1 registry, remote lock, vetoes, transaction privacy, MPC threshold signatures, or project-paid gas. Holders can use the opt-in modules in `src/modules/` (`Glaux7579Adapter` validators and hooks, `GlauxPqDailyModule`, `GlauxPqPolicyModule`) for spending limits, delays, or timelocks. A delegated module runs in the account’s storage context and can move funds while active, so modules require independent audit and qualification ([Specification §1.3](docs/spec/spec-part-01.md#13-non-goals), [architectural rationale](docs/overview.md#architectural-rationale-and-contract-vs-client-boundary)).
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

Follow [BUILDING.md](BUILDING.md) to build and test a clean checkout. The [CI workflow](.github/workflows/ci.yml) records the automated checks, including [`.github/tools/check_docs_consistency.py`](.github/tools/check_docs_consistency.py) for status versions, links, anchors, factual regressions, and internal-leak boundaries. Note that the main CI test steps for `v0.9.0` exclude 543 Solidity test methods on Prague and 618 on Osaka (including 132 `PqbProps` negative mutation tests / 3,262 cases, whose former fixture-address collision is resolved locally but which stay excluded because the PQB corpus is untracked, 13 `-vvv` trace tests, of which the 2 return-guard tests run in a dedicated `-vvv` step, and the Solidity-to-oracle parity writer). CI also checks `CHECKS_HASH` with `check_checks_hash.py --pre-canonical`, Prague/Osaka bytecode identity against `codehash.lock`, and strict Osaka EIP-170 sizes (`test/size/GlauxSize.t.sol`), scans the tracked tree with `tree_scan.py`, and scans the tracked release tree with `gitleaks` (in addition to fixture checks). See [CONTRIBUTING.md](CONTRIBUTING.md) for contribution requirements.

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
- [docs/pq-stark-aggregator-spec.md](docs/pq-stark-aggregator-spec.md) — transparent STARK aggregator (`StarkBatchAggregator`) for post-quantum daily authorization.
- [docs/pq-aa-matrix.md](docs/pq-aa-matrix.md) — PQ-AA compatibility matrix: simulation, admission, and inclusion across networks.
- [docs/erc7579-interop.md](docs/erc7579-interop.md) — ERC-7579 module interoperability through `Glaux7579Adapter`.
- [docs/bundler-and-erc6492.md](docs/bundler-and-erc6492.md) — ERC-4337 bundler qualification and ERC-6492 verification.
- [docs/recovery-proof-runbook.md](docs/recovery-proof-runbook.md) — public recovery proof runbook: collection and verification procedure.
- [docs/l1-l2-keystore-proofs.md](docs/l1-l2-keystore-proofs.md) — research proposal for L1→L2 state proofs of MIGRA and post-quantum reserve continuity.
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
