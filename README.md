# glaux

Glaux is a sovereign Ethereum smart account built for personal self-custody.
You control it with your own keys, without a seed phrase or a vendor's server.
Two keys authorize spending. Glaux is designed for everyday use on a phone and
supports passkeys, security keys, and compatible hardware wallets.

You can replace a lost or compromised key on-chain. The account keeps the same
address across compatible networks, even when you change phones or wallet apps.

## Status

Glaux `v0.15.0` includes the undeployed `k2` core candidate. The frozen `v0.6.0` `k1` core (`d7dfcb46`) is live on four Sepolia testnets.
Both are unaudited research software (`canonical: false`). An external audit is pending. Do not hold real funds.

[Security policy](SECURITY.md) · [Evidence](docs/evidence.md) · [Testnet deployments](#testnet-deployments)

[![ci](https://github.com/glaux-eth/glaux/actions/workflows/ci.yml/badge.svg)](https://github.com/glaux-eth/glaux/actions/workflows/ci.yml)
[![Licence: MIT](https://img.shields.io/badge/Licence-MIT-blue.svg)](docs/licences.md)

## Three everyday situations

- **Changing your phone across networks.** Register three or four equal keys at creation (or enroll a fourth key later), such as `A+B` for daily smartphone use and an independent `C+D` pair kept offline. Replace a lost or retired key once and keep the same address across compatible chains. Deliver the signed change immediately on active networks, or apply it lazily on any other network together with the next spend ([concepts](docs/concepts.md), [recovery walkthrough](docs/recovery-walkthrough.md)).
- **Wallet app disappears.** No vendor server or original app is required. Use accessible chain history or saved signed records to prepare catch-up transactions with a compatible client. The [zero-server recovery page](apps/recovery-web/README.md) rebuilds `k1` history from direct classical transactions.
- **Assets arrive on a network you have never used.** Anyone can add a compatible network without permission ([add a chain](docs/add-a-chain.md)). Once the core contracts are deployed there, a transaction can deploy the account at the same address, replay signed key changes in order, and send funds. Split long histories to fit the network's [transaction limits](docs/replay-cost-curve.md).

For example, suppose an account holds funds on Ethereum, Base, and Arbitrum, and the phone is replaced. Two surviving keys sign one replacement and deliver it immediately on Base. When funds are later spent on Arbitrum, the wallet submits `updateAndSpend` with the already-signed replacement and the spend in one transaction, with no second signature for the key change. Because all six pairs in a four-key set share equal authority in the core, keeping both daily keys (`A+B`) usable from one unlocked device or sync account forms a **single compromise domain**; keeping `C+D` independent protects against loss ([fourth-key rules](docs/spec/spec-part-03.md#76-fourth-key-addition-and-removal)).

## What sets glaux apart

- **Built-in post-quantum reserve (`SLH-DSA`, FIPS 205).** Optional in the contract (`m = 0..4`) and required by compliant clients wherever the device supports it, with two custody profiles: a hardware-backed device keystore or encrypted backup with no paper seed phrase, or separate offline media. Stateless `SLH-DSA-SHA2-128s` means no signing state to lose and zero post-quantum verification gas on daily hybrid spends. Accounts can also start post-quantum-only (`n = 0`, `m = 2..4`) from block 0 through the `2,058 B` zero-storage Solidity verifier ([`GlauxSlhVerifier.sol`](src/GlauxSlhVerifier.sol)). Classical keys can never alter or remove a reserve of two or more post-quantum keys; two reserve keys authorize chain-agnostic `MIGRA` to retire classical signing or `SEL_UPGRADE` to replace the core at the same address ([post-quantum design](docs/post-quantum.md)).
- **Everyday ergonomics on today's EVM.** Each account is a deterministic `CREATE2` clone with a 52-byte EIP-1167 variant that receives ETH even from 2,300-gas transfers. Batch approve-and-swap calls atomically in one transaction ([primitives](docs/primitives.md)), sign gasless two-key logins via `ERC-1271` or a compatible `ERC-6492` verifier before deployment (for accounts without post-quantum fingerprints), and verify `P-256` on the native precompile (`0x100`) with a pinned MIT software fallback (`P256Verifier`). Use `ERC-4337` or submit native transactions independently of bundler limits. Mix raw `P-256`, WebAuthn `P-256`, raw `secp256k1`, and readable EIP-712 `secp256k1` keys in one quorum ([keys and signatures](docs/keys-and-signatures.md)).
- **Contained, revocable modules (`ERC-7579`).** Modules ship off by default. When an opt-in module or `Glaux7579Adapter` is active, the immutable core verifies the module code hash, checks eight protected storage slots on every return, blocks EIP-7702 delegation targets (`0xef0100` on the live `v0.6.0` core; the local `v0.15.0` candidate blocks the whole `0xef01` prefix), and lets two holder keys unplug a module in `O(1)` without calling `onUninstall` ([module controls](docs/overview.md#opt-in-erc-7579-modularity-glaux7579adapter)).
- **No waiting for a hard fork.** Everything in the core runs on today's EVM using `ecrecover`, the SHA-256 precompile, and `0x100` (with software fallback). Experimental opt-in research also explores same-address EOA-to-PQ migration under draft EIP-7851 and EIP-8151 ([local simulation](docs/eip7851-migration.md)) and transparent STARK signature batching in [`pq-stark-prover`](https://github.com/glaux-eth/pq-stark-prover) ([Poseidon2 verifier](docs/poseidon2-deep-fri.md)).

## Zero-server recovery app

[`apps/recovery-web`](apps/recovery-web/README.md) is a static page with no server, build step, or dependencies. The page sends requests only to the selected RPC endpoints and never asks for a private key or seed phrase.

- **Two-key signing** for key changes and spends with EIP-712 wallet accounts and WebAuthn passkeys ([signing](apps/recovery-web/README.md#sign-with-two-keys)).
- **Device handoff** by JSON or QR frames, so the second key can sign elsewhere.
- **`GLXC` recovery capsules** with offline structure and digest checks, plus live state and freshness checks through one or two RPCs. Use the SDK to authenticate imported signatures ([capsules](apps/recovery-web/README.md#recovery-capsules)).
- **Offline planning** for multichain catch-up, `MIGRA` delivery, and spends using supplied signatures.

Deployment checks, transaction planning, and a `live_fresh` capsule verdict are limited to the pinned `v0.6.0` `k1` contracts.

## Self-custody modules and tooling

Contracts in this list are opt-in, unaudited, and intended for local test benches.

- **AI agent budget (`Agent Pocket`).** Daily caps on immediate spending, delays for larger transfers, and an emergency freeze for automation keys. The holder keeps the main signing quorum separate ([recipe](docs/recipes/agent-pocket.md)).
- **Inheritance ([`GlauxStagioniEscrow`](src/modules/GlauxStagioniEscrow.sol)):** time-locked tranches of ETH and ERC-20 tokens.
- **Session keys ([`GlauxDefiSessionValidator`](src/modules/GlauxDefiSessionValidator.sol)):** allowlisted contract functions with ETH and call-count caps. Call arguments, recipients, and ERC-20 amounts are not restricted ([guide](docs/defi-sessions.md)).
- **Coalition policy ([`GlauxCoa7579Validator`](src/modules/GlauxCoA7579Validator.sol)).** Checks rotations of enrolled seats through a pinned external policy verifier and caps fees per self-funded rotation UserOperation. The validator requires a separately supplied verifier. See the [draft ERC-8596 Conservation of Authority Migration Gate](https://github.com/ethereum/ERCs/pull/2455).
- **Custody lint and simulation.** The offline [SDK custody linter](docs/sdk.md#custody-and-policy-linter) audits physical custody layouts and policy rotations. The [survival simulator](docs/survival-simulator/) includes `auditCustodyGeometry`.
- **Experimental capability fragments ([`GlauxCapabilityFragmentAccount`](src/modules/GlauxCapabilityFragmentAccount.sol)):** a transfer-only spending-class account. Fast signers must durably reserve each leaf before signing, and unsupported assets cannot be recovered ([evidence](docs/evidence.md#experimental-capability-fragments)).

## `k2` core hardening

The local `v0.15.0` candidate includes these changes.

- **Delegation guard:** module admission rejects the whole `0xef01` prefix.
- **Upgrade confinement:** `INIT_POLICY_SLOT` confinement now applies to `GlauxCoreReplacementV2`.
- **Arithmetic safety.** `bumpNonce` checks for overflow. The module return guard uses full-width arithmetic for the nonce and scheme epoch checks.
- **Runtime sizes.** `GlauxAccount` is `22,948 B` and `GlauxSlhVerifier` is `2,058 B`.

## Security at a glance

Core native authorization guarantees from [Specification §10.1](docs/spec/spec-part-04.md#101-assets-and-adversaries):

| Adversary | Guarantee | Non-guarantee |
| --- | --- | --- |
| One stolen classical key | Cannot spend funds or change configuration (threshold 2). | — |
| Remote attacker with no keys | No authority beyond what is committed in the address or signed by a valid quorum. | May deploy or initialize the clone, deposit funds, or submit valid public authorizations. |
| Two stolen classical keys | Cannot replace or remove a post-quantum reserve at `m >= 2`. | Full control over classical spending and classical configuration (and can add fingerprints when `m < 2`). |
| Relayer, bundler, or paymaster | Cannot forge signatures, alter a signed batch, or reorder key changes (strict `updateNonce + 1`). | Censorship and transaction delay within `validUntil`. |
| Adversary breaking classical curves | Cannot alter committed post-quantum fingerprints; `MIGRA` disables classical paths on that network and survives classical key rotations. | Can spend balances until `MIGRA` lands on each network (per-chain race). |

See [docs/threat-model.md](docs/threat-model.md) for the full adversary analysis and [keys left and what can be recovered](docs/client-guidance.md#keys-left-and-what-can-be-recovered) for the complete key-recovery matrix.

## Testnet deployments

The [k1 deployment manifest](deploy/glaux-k1-testnet-candidate.json) records the six frozen `v0.6.0` core contracts (`d7dfcb46`, `canonical: false`) at identical `CREATE2` addresses on four Sepolia testnets. See the [shared addresses and verification commands](docs/multichain.md#live-tier-1-testnets-v060-pre-canonical-candidate-canonical-false). The [k2 manifest](deploy/glaux-k2-testnet-candidate.json) records the local `v0.15.0` candidate (`canonical: false`).

| Network | Chain ID | Deployment record |
| --- | ---: | --- |
| Ethereum Sepolia | 11155111 | [11155111.json](deploy/chains/11155111.json) |
| Arbitrum Sepolia | 421614 | [421614.json](deploy/chains/421614.json) |
| Base Sepolia | 84532 | [84532.json](deploy/chains/84532.json) |
| OP Sepolia | 11155420 | [11155420.json](deploy/chains/11155420.json) |

### Published live proofs and device probe

- **Multi-testnet recovery ([Issue #46](docs/proofs/issue-46/README.md)).** Software signers simulated losing `A+B` on Ethereum Sepolia and delivered both signed replacements plus a spend atomically at creation on Arbitrum Sepolia with real testnet gas (`86,112` gas initial spend, `124,651` gas first key replacement, `448,249` gas atomic delivery on Arbitrum Sepolia; [runbook](docs/recovery-proof-runbook.md)).
- **Bundler and deployless ERC-6492 probes ([Issue #47](docs/proofs/issue-47/live-v060-matrix.md)).** Read-only probes across all four Sepolia testnets recorded valid deployless ERC-6492 checks on all four networks and verification gas below `500,000` on six of eight network-bundler pairs (neither Ethereum Sepolia probe met the `500,000` cap). Live UserOperation admission, inclusion, and third-party verifier checks remain open ([PQ-AA matrix](docs/pq-aa-matrix.md)).
- **Test your own phone.** The two Safari passkey rows in the [hardware qualification matrix](docs/device-testing.md#hardware-qualification-matrix) are `founder-verified` for WebAuthn only. The other six rows remain `untested`. Run the zero-backend [device compatibility probe](docs/device-probe/README.md) with an unfunded throwaway wallet and share the JSON report on [Issue #26](https://github.com/glaux-eth/glaux/issues/26).

### TypeScript SDK and verifier packages

Install the client SDK and standalone Solidity verifier from npm:

```bash
npm install @glaux-eth/sdk
npm install @glaux-eth/slh-dsa-verifier
```

`@glaux-eth/slh-dsa-verifier` (`0.2.0`) is a separate Solidity package. At the `v0.15.0` repository release, the SDK's npm `latest` and `alpha` tags were recorded at `0.12.0`. The [SDK in this checkout](docs/sdk.md#package) is `0.15.0`, depends only on `@noble/curves` and `@noble/hashes` at runtime, and includes these features.

- **Offline pre-deposit checks:** verify counterfactual addresses and every classical and `SLH-DSA` birth proof (`glaux-sdk verify-address`), screen destinations for lookalikes and EIP-7702 delegates (`preflightGuards`), and catch shared passkey relying-party IDs (`auditPasskeyRpIds`).
- **Server-free recovery:** rebuild account state from chain history, export AES-256-GCM recovery descriptors (`glaux.encrypted-backup.v1`), decode calldata risks before signing via the [independent intent verifier](sdk/src/intent/verifier.ts), and support EIP-5792 and EntryPoint v0.7 (v0.8/v0.9 operation hashes are for off-chain tooling only; the account accepts v0.7).
- **Write-before-sign journal:** `guardBeforeSign` reserves each authorization slot in a shared local `FileJournalStore` to block conflicting updates at the same counter.

See [docs/sdk.md](docs/sdk.md) and the [offline multi-testnet demo](docs/sdk.md#multi-testnet-example).

## Continuous assurance

- **Seeded fuzz and invariant CI** on Prague and Osaka, on pushes to `main`, release tags, nightly, and on demand ([workflow](.github/workflows/fuzz-assurance.yml)).
- **Reproducible bytecode.** [`codehash.lock`](codehash.lock) pins 50 entries. CI checks bytecode identity across Prague and Osaka.
- **Size limits:** the strict Osaka size suite runs `44` checks (`GlauxSize`).
- **Oracle parity:** all `15,057` `ParityRead` oracle vectors run in CI.
- **Mutation testing:** the targeted mutation catalog lists 153 targets (115 module, 31 core, 7 `GlauxCoreReplacementV2` upgrade targets).
- **Real devices:** Safari passkeys on MacBook Pro and iPhone 15 Pro are `founder-verified` for WebAuthn only ([Issue #26](https://github.com/glaux-eth/glaux/issues/26)).

The `v0.11.0` snapshot counted `541` methods on Prague and `616` on Osaka excluded from the main Solidity CI runs. See the [CI scope and exclusions](docs/evidence.md#current-ci-scope-and-exclusions) and [assurance status](docs/assurance-status.md).

## Build and verify

Verify a counterfactual glaux address and all classical and `SLH-DSA` birth proofs offline using only Python's standard library:

```bash
python3 -I -S -B scripts/tools/verify_address.py --proofs all \
  --init-hash "$GLAUX_INIT_HASH" birth-artifact.json
```

Replace `birth-artifact.json` with your birth artifact and set `GLAUX_INIT_HASH` to the independently verified clone initcode hash for the target deployment. **Check the certificate status even on exit `0`.** The command above checks every proof but leaves expected keys unchecked (`PARTIAL_VERIFIED`). Supply independent expectations for every key and any initial module and policy to obtain `VERIFIED` ([verification flags](docs/client-guidance.md#14-verify-counterfactual-addresses-and-all-birth-proofs-offline-before-funding)).

Core constructors pin dependency runtime code hashes (`CHECKS_HASH`, `COLD_HASH`, `P256_SOFT_HASH`, `SLH_VERIFIER_HASH`). The documented toolchain pins Foundry `1.7.1`, `solc 0.8.28` on the legacy pipeline (`solc 0.8.21` with `via_ir` for vendored `P256Verifier`), `evm_version = "prague"`, `10,000` optimizer runs, `bytecode_hash = "none"`, and Python `3.12`.

See [BUILDING.md](BUILDING.md), [docs/assurance-status.md](docs/assurance-status.md), and [docs/evidence.md](docs/evidence.md).

## Documentation

**Reading paths**

- **Account holder:** [docs/overview.md](docs/overview.md) → [docs/recovery-walkthrough.md](docs/recovery-walkthrough.md) → [docs/faq.md](docs/faq.md)
- **Wallet builder:** [docs/overview.md](docs/overview.md) → [docs/client-guidance.md](docs/client-guidance.md) → [docs/sdk.md](docs/sdk.md) → [docs/spec/README.md](docs/spec/README.md)
- **Security reviewer:** [docs/threat-model.md](docs/threat-model.md) → [docs/spec/README.md](docs/spec/README.md) → [docs/evidence.md](docs/evidence.md)

**Guides and references**

- **DeFi sessions:** [Set up and manage session keys](docs/defi-sessions.md).
- **Core design:** [overview](docs/overview.md), [concepts](docs/concepts.md), [primitives](docs/primitives.md), [keys and signatures](docs/keys-and-signatures.md), [multichain](docs/multichain.md), [FAQ](docs/faq.md), [glossary](docs/glossary.md), [whitepaper](docs/whitepaper.md), [survival simulator](docs/survival-simulator/).
- **Recovery and builders:** [recovery walkthrough](docs/recovery-walkthrough.md), [zero-server recovery page](apps/recovery-web/README.md), [TypeScript SDK](docs/sdk.md), [client guidance](docs/client-guidance.md), [Agent Pocket recipe](docs/recipes/agent-pocket.md), [add a chain](docs/add-a-chain.md), [recovery proof runbook](docs/recovery-proof-runbook.md), [replay cost curve](docs/replay-cost-curve.md).
- **Post-quantum and modules:** [post-quantum design](docs/post-quantum.md), [PQ daily modules](docs/pq-daily-aggregation.md), [ERC-7579 interop](docs/erc7579-interop.md), [bundler and ERC-6492](docs/bundler-and-erc6492.md), [PQ-AA matrix](docs/pq-aa-matrix.md), [L1–L2 keystore proofs](docs/l1-l2-keystore-proofs.md), [EIP-7851/8151 EOA migration](docs/eip7851-migration.md), [Hegotá runbook](docs/hegota-devnet1-runbook.md), [STARK batch aggregator](docs/pq-stark-aggregator-spec.md), [Poseidon2 DEEP-FRI verifier](docs/poseidon2-deep-fri.md).
- **Specification, security, and comparisons:** [protocol specification](docs/spec/README.md), [threat model](docs/threat-model.md), [quorum and r-value analysis](docs/quorum-and-r-value-analysis.md), [assurance status](docs/assurance-status.md), [evidence](docs/evidence.md), [device testing](docs/device-testing.md), [wallet comparison](docs/comparison.md), [comparative recovery fixtures](docs/e8-comparative-fixtures.md), [milestones](docs/milestones.md), [licences](docs/licences.md).

### Related repositories

- [slh-dsa-verifier](https://github.com/glaux-eth/slh-dsa-verifier) — standalone Solidity verifier package (`v0.2.0`; core `GlauxSlhVerifier.sol` unchanged from `v0.1.0`).
- [leansphincs-verifier](https://github.com/glaux-eth/leansphincs-verifier) — standalone Solidity and Yul verifier for Keccak-256 `leanSPHINCS-160`, a parameter set outside FIPS 205. The `v0.1.0` release uses about 93.1k execution gas.
- [fips205-evm-bench](https://github.com/glaux-eth/fips205-evm-bench) — FIPS 205 verification benchmarks on the EVM.
- [pq-stark-prover](https://github.com/glaux-eth/pq-stark-prover) (`v2.0.0`) — post-quantum signature verification and STARK proving:
  - five schemes: `SLH-DSA-SHA2-128s`, `leanSPHINCS-160`, `Falcon-512`, `ML-DSA-65`, and stateful `leanXMSS`;
  - a standalone `#![no_std]` `eip8288-adapter` with 211 canonical vectors;
  - parallel FFT, Merkle, and query proving;
  - a three-column Ethereum PQ benchmark harness (`benchmarks/ethereum-pq/`).
  - Earlier live receipts: [`v1.0.0` live testnet receipts](https://github.com/glaux-eth/pq-stark-prover/blob/v2.0.0/quorum/reports/v1-testnet/README.md).
- [glaux-eth/.github](https://github.com/glaux-eth/.github) — organization profile and repository index.

## Operational limits

Permanent design boundaries of the contract layer:

- **No single-key recovery.** Recovery requires two distinct keys from the same group (two classical keys before `MIGRA`, or two reserve `SLH-DSA` keys for `MIGRA`, `SEL_UPGRADE`, or `MODE_PQ` operations); a classical key and a reserve key never combine.
- **Lagging networks and equivocation.** Old keys remain valid on lagging networks until undelivered changes arrive, and signing two conflicting changes at the same `updateNonce` forks the account across networks.
- **Post-quantum scope.** Formal QROM analysis remains open; on hybrid accounts, classical keys can still spend until `MIGRA` lands on each network (native `n = 0` accounts eliminate that window from block 0).
- **Active opt-in modules.** Modules are off by default, but an active delegated module runs in the account's storage context and can move funds until revoked.
- **Chain history, discovery data, and native gas.** Server-free recovery requires the account address or `BirthSegment` (without a locator or a surviving classical key, discovery falls back to a full-chain `topic0` scan and clone verification; native `n = 0` accounts emit no `Discover` logs, and key-based discovery excludes migrated and upgraded copies), accessible chain history or saved public artifacts, usable signers, and native gas on the target network.

Full boundary details live in [docs/threat-model.md](docs/threat-model.md) and [docs/client-guidance.md](docs/client-guidance.md).

## Licence

Contract sources under `src/` are licensed under MIT ([Specification §1.2](docs/spec/spec-part-01.md#12-requirements)). Vendored Solidity (`p256-verifier`, `forge-std`) and direct runtime dependencies carry permissive licences. The test-only `account-abstraction` `v0.7.0` dependency (GPL-3.0 / LGPL-3.0-only) is excluded from the committed release tree and fetched only for tests; full dependency licences and test-only exceptions (NIST ACVP vectors and one Unlicense file) live in [docs/licences.md](docs/licences.md).

No patent review has been performed; this is not legal advice.

## Contributing

The repository is [`github.com/glaux-eth/glaux`](https://github.com/glaux-eth/glaux). Contributions are welcome through [issues](https://github.com/glaux-eth/glaux/issues) and [pull requests](https://github.com/glaux-eth/glaux/pulls); pull requests are reviewed and merged by the repository owner. See [CONTRIBUTING.md](CONTRIBUTING.md) for repository constraints and [SECURITY.md](SECURITY.md) for vulnerability reporting.

## Contact

[glaux-eth@protonmail.com](mailto:glaux-eth@protonmail.com)

---

Author: Samuele Martinalli ([@bernalli](https://github.com/bernalli))

[Implementation and review credits](AUTHORS)
