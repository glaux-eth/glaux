# glaux

**Delegate convenience. Depend on no one.**

A stolen seed phrase stays valid even after recovery. An app-managed wallet can leave its holder stranded when a provider shuts down. **Glaux** is a sovereign self-custody architecture for Ethereum that lets holders replace keys, switch wallet software, and change signing algorithms while keeping the same account address.

- **No seed phrase or master key.** With classical signing, any two of three or four independent keys (`2-of-3` or `2-of-4`) can spend or replace a lost or stolen key on-chain. Mix phones, passkeys, security keys, and hardware wallets in the same account.
- **No app, cloud, or bundler lock-in.** A compatible client or the [server-free recovery page](apps/recovery-web/README.md) can rebuild account history and prepare transactions. Submit transactions directly using the network's native gas token. `GlauxEntry` can create the account and run its first operation in one transaction.
- **One `CREATE2` address across compatible networks. Sign each key rotation once.** Replay the same signed changes in order on each network, including one where the account has never been deployed. Apply them immediately or bundle them with the next spend in a single transaction (`updateAndSpend`).
- **`0 B` of private backup for published updates.** A compatible client can rebuild the account's history from accessible chain data given the account address or creation record. With a usable signing pair, the holder can resume using the account after losing app data. [Recovery walkthrough](docs/recovery-walkthrough.md)
- **Built-in post-quantum upgrade authority on today's EVM.** Commit at least two stateless `SLH-DSA` (FIPS 205) reserve keys at creation to put the reserve beyond the authority of classical keys. Two reserve keys can retire classical signing (`MIGRA`) or replace the core (`SEL_UPGRADE`) at the same address without a hard fork. Ordinary hybrid spends incur zero reserve verification gas. Accounts can also start with reserve keys only. [Reserve design](docs/post-quantum.md)

## Status

**`v0.14.0` · Testnets only · Unaudited (external audit pending) · Physical devices untested · Do not hold real funds.** Reference candidate (`canonical: false`). [Security policy](SECURITY.md) · [Evidence](docs/evidence.md) · [Testnet deployments](#testnet-deployments)

[![ci](https://github.com/glaux-eth/glaux/actions/workflows/ci.yml/badge.svg)](https://github.com/glaux-eth/glaux/actions/workflows/ci.yml)
[![Licence: MIT](https://img.shields.io/badge/Licence-MIT-blue.svg)](docs/licences.md)

## How a key replacement works

If a phone is lost, two surviving keys sign its replacement once and deliver it immediately on any active network. On the first spend on another network, the wallet creates the account at the same address and uses `updateAndSpend` to apply the already-signed change and spend in the same transaction. Anyone can deploy the core contracts needed on an additional compatible network. [Add a chain](docs/add-a-chain.md) · [Live recovery proof](docs/proofs/issue-46/README.md)

A classical account can start with three or four equal keys, or enroll a fourth later. With a four-key setup, `A+B` can serve as the daily pair and `C+D` as an independent exit pair. All six pairs have equal authority. If one unlocked device or sync account can access both daily keys, those keys form a **single compromise domain**. [Fourth-key rules](docs/spec/spec-part-03.md#76-fourth-key-addition-and-removal)

## What sets glaux apart

- **Everyday transactions and gasless logins.** Receive ETH even through a 2,300-gas transfer, or batch an approval and swap in one transaction. Sign two-key logins via `ERC-1271`, or use `ERC-6492` before deployment for accounts without reserve fingerprints. `ERC-4337` is optional. [Account operations](docs/primitives.md) · [Bundler and verifier compatibility](docs/bundler-and-erc6492.md)
- **Flexible signer support.** Mix raw or WebAuthn `P-256` with raw or EIP-712 `secp256k1`. Glaux verifies `P-256` using the `0x100` precompile where available and a pinned MIT-licensed software verifier elsewhere. [Keys and signatures](docs/keys-and-signatures.md)
- **Daily budget for an AI agent (`Agent Pocket`).** Add opt-in spending caps, delays, and an emergency freeze for automation keys without exposing the main signing quorum ([Agent Pocket recipe](docs/recipes/agent-pocket.md)).
- **Contained, revocable modules (`ERC-7579`).** Modules ship off by default. When an opt-in module or `Glaux7579Adapter` is active, the immutable core verifies the module code hash, checks eight protected storage slots on every return, blocks EIP-7702 delegation targets (`0xef0100`), and lets two holder keys unplug a module in `O(1)` without calling `onUninstall` ([module controls](docs/overview.md#opt-in-erc-7579-modularity-glaux7579adapter)).
- **Custody tools and opt-in contracts.** Check where signing keys share custody with the offline `coa-lint` tool or the survival simulator. Opt-in contracts include time-locked inheritance, scoped DeFi session keys, and experimental transfer-only spending accounts. These contracts are unaudited and for local testing only. [Survival simulator](docs/survival-simulator/) · [Opt-in contracts](docs/overview.md#opt-in-contracts) · [Experimental evidence](docs/evidence.md#experimental-capability-fragments)

## Security at a glance

Core native authorization guarantees from [Specification §10.1](docs/spec/spec-part-04.md#101-assets-and-adversaries):

| Adversary | Guarantee | Non-guarantee |
| --- | --- | --- |
| One stolen classical key | Cannot spend funds or change configuration (threshold 2). | — |
| Remote attacker with no keys | No authority beyond what is committed in the address or signed by a valid quorum. | May deploy or initialize the clone, deposit funds, or submit valid public authorizations. |
| Two stolen classical keys | Cannot replace or remove a reserve at `m >= 2`. | Full control over classical spending and classical configuration (and can add fingerprints when `m < 2`). |
| Relayer, bundler, or paymaster | Cannot forge signatures, alter a signed batch, or reorder key changes (strict `updateNonce + 1`). | Censorship and transaction delay within `validUntil`. |
| Adversary breaking classical curves | Cannot alter committed reserve fingerprints. `MIGRA` disables classical paths on that network and survives classical key rotations. | Can spend balances until `MIGRA` lands on each network (per-chain race). |

See [docs/threat-model.md](docs/threat-model.md) for the full adversary analysis and [keys left and what can be recovered](docs/client-guidance.md#keys-left-and-what-can-be-recovered) for the complete key-recovery matrix.

## Testnet deployments

The [candidate manifest](deploy/glaux-k1-testnet-candidate.json) records the six frozen `v0.6.0` core contracts (`d7dfcb46`, `canonical: false`) at identical `CREATE2` addresses on four Sepolia testnets. See the [shared addresses and verification commands](docs/multichain.md#live-tier-1-testnets-v060-pre-canonical-candidate-canonical-false).

| Network | Chain ID | Deployment record |
| --- | ---: | --- |
| Ethereum Sepolia | 11155111 | [11155111.json](deploy/chains/11155111.json) |
| Arbitrum Sepolia | 421614 | [421614.json](deploy/chains/421614.json) |
| Base Sepolia | 84532 | [84532.json](deploy/chains/84532.json) |
| OP Sepolia | 11155420 | [11155420.json](deploy/chains/11155420.json) |

### Published live proofs and device probe

- **Multi-testnet recovery ([Issue #46](docs/proofs/issue-46/README.md)).** Software signers simulated losing `A+B` on Ethereum Sepolia and delivered both signed replacements plus a spend atomically at creation on Arbitrum Sepolia with real testnet gas (`86,112` gas initial spend, `124,651` gas first key replacement, `448,249` gas atomic delivery on Arbitrum Sepolia; [runbook](docs/recovery-proof-runbook.md)).
- **Bundler and deployless ERC-6492 probes ([Issue #47](docs/proofs/issue-47/live-v060-matrix.md)).** Read-only probes across all four Sepolia testnets recorded valid deployless ERC-6492 checks on all four networks and verification gas below `500,000` on six of eight network-bundler pairs (neither Ethereum Sepolia probe met the `500,000` cap). Live UserOperation admission, inclusion, and third-party verifier checks remain open. [Account abstraction compatibility](docs/pq-aa-matrix.md)
- **Test your own phone.** Every entry in the [hardware qualification matrix](docs/device-testing.md#hardware-qualification-matrix) is still `untested`. Run the zero-backend [device compatibility probe](docs/device-probe/README.md) with an unfunded throwaway wallet and share the JSON report on [Issue #26](https://github.com/glaux-eth/glaux/issues/26).

### TypeScript SDK and verifier packages

Install the client SDK and standalone Solidity verifier from npm:

```bash
npm install @glaux-eth/sdk
npm install @glaux-eth/slh-dsa-verifier
```

`@glaux-eth/slh-dsa-verifier` (`0.2.0`) is a separate Solidity package. `@glaux-eth/sdk` (`0.14.0` in this release; npm currently serves `0.12.0` under `latest` and `alpha` until `0.14.0` is published; runtime dependencies `@noble/curves` and `@noble/hashes` only) ships with:

- **Offline pre-deposit checks:** verify counterfactual addresses and every classical and `SLH-DSA` birth proof (`glaux-sdk verify-address`), screen destinations for lookalikes and EIP-7702 delegates (`preflightGuards`), and catch shared passkey relying-party IDs (`auditPasskeyRpIds`).
- **Server-free recovery:** rebuild account state from chain history, export AES-256-GCM recovery descriptors (`glaux.encrypted-backup.v1`), decode calldata risks before signing via the [independent intent verifier](sdk/src/intent/verifier.ts), and support EIP-5792 and EntryPoint v0.7 (v0.8/v0.9 operation hashes are for off-chain tooling only; the account accepts v0.7).
- **Write-before-sign journal:** `guardBeforeSign` reserves each authorization slot in a shared local `FileJournalStore` to block conflicting updates at the same counter.

See [docs/sdk.md](docs/sdk.md) and the [offline multi-testnet demo](docs/sdk.md#multi-testnet-example).

## Build and verify

Verify a counterfactual glaux address and all classical and `SLH-DSA` birth proofs offline using only Python's standard library:

```bash
python3 -I -S -B scripts/tools/verify_address.py --proofs all \
  --init-hash "$GLAUX_INIT_HASH" birth-artifact.json
```

Replace `birth-artifact.json` with your birth artifact and set `GLAUX_INIT_HASH` to the independently verified clone initcode hash for the target deployment. **Check the certificate status even on exit `0`.** The command above checks every proof but leaves expected keys unchecked (`PARTIAL_VERIFIED`). Supply independent expectations for every key and any initial module and policy to obtain `VERIFIED` ([verification flags](docs/client-guidance.md#14-verify-counterfactual-addresses-and-all-birth-proofs-offline-before-funding)).

Core constructors pin dependency runtime code hashes (`CHECKS_HASH`, `COLD_HASH`, `P256_SOFT_HASH`, `SLH_VERIFIER_HASH`). The documented toolchain pins Foundry `1.7.1`, `solc 0.8.28` on the legacy pipeline (`solc 0.8.21` with `via_ir` for vendored `P256Verifier`), `evm_version = "prague"`, `10,000` optimizer runs, `bytecode_hash = "none"`, and Python `3.12`. Current [`codehash.lock`](codehash.lock) pins 49 entries with identical Prague and Osaka bytecode. The strict Osaka size suite runs `43` checks (`GlauxSize`). The targeted mutation catalog lists 142 targets (104 module, 31 core, 7 `GlauxCoreReplacementV2` upgrade targets). Prague LCOV branch coverage (`v0.11.0`) reached `100.00%` across all 31 executable `src/` files (`1,217/1,217` branches). CI runs Solidity suites on Prague and Osaka (excluding `541` methods on Prague and `616` on Osaka, with `GlauxCoreReplacementV2` and both return-guard traces run separately at `-vvv`), all `15,057` `ParityRead` oracle vectors, `CHECKS_HASH` and `codehash.lock` verification, documentation consistency, and tracked-tree hygiene.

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
- **Reserve keys and modules:** [Daily signing modules](docs/pq-daily-aggregation.md), [ERC-7579 interop](docs/erc7579-interop.md), [L1–L2 keystore proofs](docs/l1-l2-keystore-proofs.md), [EIP-7851/8151 EOA migration](docs/eip7851-migration.md), [Hegotá runbook](docs/hegota-devnet1-runbook.md), [STARK batch aggregator](docs/pq-stark-aggregator-spec.md), [Poseidon2 DEEP-FRI verifier](docs/poseidon2-deep-fri.md).
- **Specification, security, and comparisons:** [protocol specification](docs/spec/README.md), [threat model](docs/threat-model.md), [quorum and r-value analysis](docs/quorum-and-r-value-analysis.md), [assurance status](docs/assurance-status.md), [evidence](docs/evidence.md), [device testing](docs/device-testing.md), [wallet comparison](docs/comparison.md), [comparative recovery fixtures](docs/e8-comparative-fixtures.md), [milestones](docs/milestones.md), [licences](docs/licences.md).

### Related repositories

- [slh-dsa-verifier](https://github.com/glaux-eth/slh-dsa-verifier) — standalone Solidity verifier package (`v0.2.0`; core `GlauxSlhVerifier.sol` unchanged from `v0.1.0`).
- [leansphincs-verifier](https://github.com/glaux-eth/leansphincs-verifier) — standalone Keccak-256 `leanSPHINCS-160` Solidity and Yul verifier (`v0.1.0`; about 93.1k execution gas, unaudited, testnets and local tests only, not a FIPS 205 parameter set).
- [fips205-evm-bench](https://github.com/glaux-eth/fips205-evm-bench) — FIPS 205 verification benchmarks on the EVM.
- [pq-stark-prover](https://github.com/glaux-eth/pq-stark-prover) — hash-only recursive STARK prover that batches signature verification and proves threshold approval across independent signers without distributed key generation.
- [glaux-eth/.github](https://github.com/glaux-eth/.github) — organization profile and repository index.

## Operational limits

Permanent design boundaries of the contract layer:

- **No single-key recovery.** Recovery requires two distinct keys from the same group (two classical keys before `MIGRA`, or two reserve `SLH-DSA` keys for `MIGRA`, `SEL_UPGRADE`, or `MODE_PQ` operations); a classical key and a reserve key never combine.
- **Lagging networks and equivocation.** Old keys remain valid on lagging networks until undelivered changes arrive, and signing two conflicting changes at the same `updateNonce` forks the account across networks.
- **Migration and analysis limits.** On hybrid accounts, classical keys can still spend until `MIGRA` lands on each network. Reserve-only accounts (`n = 0`) start without classical keys. Formal analysis in the quantum random oracle model remains open.
- **Active opt-in modules.** Modules are off by default, but an active delegated module runs in the account's storage context and can move funds until revoked.
- **Chain history, discovery data, and native gas.** Server-free recovery needs usable signers, native gas on the target network, and accessible chain history or saved public artifacts. Start with the account address or `BirthSegment`. If both the locator and a surviving classical key are unavailable, discovery falls back to a full-chain `topic0` scan and clone verification. Native `n = 0` accounts emit no `Discover` logs, and key-based discovery excludes migrated copies. Unpublished updates must be retained separately.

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
