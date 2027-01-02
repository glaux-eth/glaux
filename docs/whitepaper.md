# glaux Whitepaper

glaux is an EVM smart account for one holder. A hybrid account starts with three or four classical keys. A native post-quantum account starts with two to four `SLH-DSA-SHA2-128s` keys. In each model, any two keys of the active group can authorize a built-in spend. Neither model requires an account-wide seed phrase.

A hybrid address can also commit to post-quantum keys at creation. Two current reserve keys can later authorize migration (MIGRA) at that address. The switch takes effect separately on each network. Until it arrives, anyone able to forge the required classical signatures can spend there. A native `n = 0` account never has that window: it starts in `MODE_PQ`, exposes no classical key, and needs no MIGRA ([Specification §5.8](spec/spec-part-02.md#58-atomic-creation-with-full-proofs)).

The normative technical specification lives in English under [`docs/spec/`](spec/README.md). Throughout this document, section references such as [Specification §5.1](spec/spec-part-02.md#51-components-and-addresses) point to that specification; see [docs/recovery-walkthrough.md](recovery-walkthrough.md) for a step-by-step recovery lifecycle and [docs/evidence.md](evidence.md) for the public verification matrix.

---

## 1. The problem and why glaux was born

Recovery after loss and revocation after theft require different operations. A seed phrase lets a holder reconstruct the same keys on a replacement device. Anyone with a complete copy can do the same. Restoring those keys leaves the copy valid and cannot reverse a finalized transfer.

A holder might separate everyday spending, experimental applications and long-term savings across three wallets. A shared seed exposes all three to one leak. Independent seeds reduce that exposure, but each adds a secret to back up, distribute across locations and recover. Storing all three backups together restores the original point of failure.

The [wallet comparison](comparison.md) identifies four relevant trade-offs. A single-owner or `1-of-n` passkey account lets one credential authorize spending. An EIP-7702 delegation leaves the underlying EOA key able to replace the delegation. Service-assisted signing or recovery can fail when a required cosigner, MPC share or enclave becomes unavailable. A chain-bound multisig can require fresh votes from retired keys on a network that missed an update.

The design goal is to preserve one deterministic account address as the holder changes devices, wallet software, networks and signing algorithms. Four risks shape the protocol.

1. **Loss or theft of a key.** Any two current classical keys can replace a missing key. The incoming key proves possession separately. With four keys, a pair kept off the phone (`C+D`) can replace both daily keys (`A+B`). If one unlocked device or sync account controls both daily keys, they form a single compromise domain and can authorize spending before replacement. [Specification §7.4](spec/spec-part-03.md#74-key-replacement-and-deferred-delivery), [§7.6](spec/spec-part-03.md#76-fourth-key-addition-and-removal)
2. **Stale authority.** A holder signs a classical replacement once without a chain ID or expiry. Each network applies changes in `updateNonce` order. A retired key retains its vote until delivery there. On an untouched network, `GlauxEntry` and `updateAndSpend` can combine creation, replay of signed changes and a spend by the current pair in one transaction. [Specification §5.7](spec/spec-part-02.md#57-signature-domains), [§7.5](spec/spec-part-03.md#75-device-replacement)
3. **Loss of a wallet provider.** The core requires no vendor key or cosigner. With the account address or `BirthSegment` and accessible history, another client can reconstruct published changes from events and calldata. Unpublished updates require saved records. Recovery still needs usable signers. A WebAuthn credential may depend on the original relying party domain. [Specification §7.9](spec/spec-part-03.md#79-recovery), [§9](spec/spec-part-03.md#9-device-compatibility)
4. **Failure of classical signatures.** Two distinct usable `SLH-DSA` reserve keys (`m >= 2`) can authorize `MIGRA` without classical signatures. Forged classical votes could still authorize spending on a network until migration executes there. Native `n = 0` accounts start with no classical signing window. The same reserve threshold governs core replacement through `SEL_UPGRADE`. [Specification §6.7](spec/spec-part-02.md#67-consequences-of-broken-curves), [§8](spec/spec-part-03.md#8-code-upgrades)

The name *glaux* (γλαύξ) refers to the little owl on the Athenian silver tetradrachm.

---

## 2. Design invariants and explicit non-goals

The contract layer enforces a narrow, fixed set of custody invariants ([Specification §1.1](spec/spec-part-01.md#11-intent)):

- On a hybrid account, any two distinct keys out of three or four equal classical keys authorize spending and classical configuration changes. On a native `n = 0` account, any two distinct keys out of two to four post-quantum reserve keys authorize built-in spending and reserve governance. The core has no key roles or waiting periods. An opt-in module can authorize additional spending under its own policy.
- The same deployment and initial configuration, including the initial module triple for native birth, produce the same `CREATE2` address on every eligible EVM network, regardless of who submits or pays for deployment.
- A key change is signed once and applies on every network, including networks reached years later, in one strict order.
- Creation happens inside the first outgoing transaction, with an on-chain possession proof from every registered key and fingerprint.
- Post-quantum fingerprints enter the address at creation; classical keys alone can never alter or remove them once post-quantum authority exists; the holder decides when to execute MIGRA, from any client and without a server.
- Receiving native value and standard tokens works at any time, including before creation on a network.
- No component has an administrator, an owner, a pause switch, a blacklist, or a protocol fee.

What the contracts deliberately leave out is equally explicit ([Specification §1.3](spec/spec-part-01.md#13-non-goals)):

- **No core spending limits, biometrics, or phone locks.** Clients handle device protections. [Opt-in modules](pq-daily-aggregation.md) can limit spending through their own routes.
- **No single-key recovery.** With a single key, nothing can be recovered. Built-in recovery requires two keys of the same group (two classical keys before MIGRA, or two keys of the post-quantum reserve to authorize MIGRA and post-quantum spending); see [§4](#4-security-model-and-operational-trade-offs) and [keys left and what can be recovered](client-guidance.md#keys-left-and-what-can-be-recovered).
- **No Ethereum L1 registry, remote lock, waiting periods, or vetoes in the core.** Each network maintains its own state independently.
- **No transaction privacy.** All public keys revealed at creation or signing and all transaction calldata are public on chain.
- **No MPC threshold signatures.** Every slot holds an individual key verified on chain.
- **No project-paid gas and no project backend for keys or recovery.** A submitter must send each transaction on the target network, while the account itself can bear the gas cost in that network's native currency through the ERC-4337 EntryPoint (unless a paymaster pays) or via a refund call in a native batch; there is no cross-network gas payment, and any convenience service must remain strictly optional and replaceable ([Specification §1.3](spec/spec-part-01.md#13-non-goals)).

---

## 3. Target scenarios

glaux separates custody from hardware vendors, wallet front ends, and individual EVM networks. Permanent operational boundaries shared across these scenarios are consolidated in [§4](#4-security-model-and-operational-trade-offs); post-release items sit in [`docs/milestones.md`](milestones.md#open-items-after-v010).

### 3.1 Everyday self-custody without a seed phrase

A holder places three classical keys on separate devices. If one device is lost, the other two keys can authorize its replacement. A client can deliver the update immediately or with a later spend. Two Safari passkey rows (MacBook Pro and iPhone 15 Pro) are `founder-verified` for WebAuthn only; the other six matrix rows remain `untested` ([device testing](device-testing.md#hardware-qualification-matrix)). A hybrid account needs at least two usable reserve keys for post-quantum migration. [Specification §6.1](spec/spec-part-02.md#61-reserve-at-creation), [§7.4](spec/spec-part-03.md#74-key-replacement-and-deferred-delivery), [§9](spec/spec-part-03.md#9-device-compatibility)

### 3.2 Hardware-wallet multisig across networks

A user who relies on dedicated hardware wallets places two hardware wallets and a passkey—or three hardware wallets—into one account. Hardware and software wallets sign readable, role-specific EIP-712 structs whose domain omits `chainId` so one signed key change carries across every network through lazy in-order delivery (signing an EIP-712 domain without `chainId` on specific hardware and software wallets is not yet verified on real devices). The account keeps one address everywhere without requiring per-network deployment ceremonies by an owner. Post-quantum hardware protection requires FIPS 205 SLH-DSA signers; most hardware wallets do not support SLH-DSA keys today, leaving such an account with reduced or absent post-quantum authority ([Specification §6.1](spec/spec-part-02.md#61-reserve-at-creation)).

### 3.3 A neutral account layer for wallet developers

A wallet team integrates glaux directly from the public specification, closed binary grammar, and independent Python oracle, without licensing constraints (MIT) or dependence on a vendor backend. The wallet chooses its own supported signers, its submitter path (a relayer, an ERC-4337 bundler, or another user account), and its client-side spending policies or biometrics. Sites verify off-chain sign-in via ERC-1271 without gas ([Specification §7.3](spec/spec-part-03.md#73-message-signatures)). Integrating wallets must implement the [client safeguards](client-guidance.md).

### 3.4 Separate storage for one holder

With four classical keys, one holder can keep two on separate devices outside the daily phone and its sync account. Those two can replace both daily keys if access to them is lost. Every pair can also spend. The [single-holder threat model](threat-model.md#assets-and-adversaries) excludes shared custody. glaux does not target teams, DAOs, or enterprise multi-party treasuries.

### 3.5 Long-term holdings prepared for post-quantum migration

A long-term holder registers three or four FIPS 205 SLH-DSA fingerprints at creation on hardware capable of holding FIPS 205 signers—tolerating the loss of at least one post-quantum key—and stores the creation data, signed key changes, and any post-quantum certificates outside the signing devices. Everyday operations pay only classical verification costs, and classical signatures authorize spending until MIGRA takes effect on each network. If elliptic-curve signatures ever become unsafe, the holder signs MIGRA once with two current post-quantum reserve keys; anyone can deliver that message to every network, even where the holder has no gas, disabling classical spending while preserving the account address and assets. Recovery and state reconstruction rely on on-chain events and calldata rather than a project server ([Specification §7.9](spec/spec-part-03.md#79-recovery)).

### 3.6 Two-key sign-in with the real account

A dApp requests a signature for authentication or off-chain authorization. The account answers with two key signatures over a digest bound to `chainId`, the account address, the message hash, and a mandatory expiry; the verifier checks it with a free `eth_call` through ERC-1271. After MIGRA, classical ERC-1271 checks are refused: `isValidSignature` answers only through an admissible post-quantum module and otherwise returns the negative magic value. For accounts not yet created on that network, the design is intended to be compatible with ERC-6492 verifiers by simulating full account creation through `GlauxEntry`; local end-to-end tests (`test/entry/GlauxErc6492E2E.t.sol`) and counterfactual `eth_call` probes against the earlier pre-`v0.4.0` candidate DAG of `2026-12-08` on Arbitrum Sepolia, Base Sepolia, and Ethereum Sepolia pass, while external third-party ERC-6492 verifiers on public networks remain unverified ([Specification §5.8](spec/spec-part-02.md#58-atomic-creation-with-full-proofs)).

---

## 4. Security model and operational trade-offs

The complete threat model lives in [`docs/threat-model.md`](threat-model.md) and wallet rules in [`docs/client-guidance.md`](client-guidance.md). This section states what the contracts guarantee, the permanent boundaries built into the design, and the cryptographic assumptions behind them.

### 4.1 Single-holder threat model and core on-chain guarantees

The model assumes **one holder** controls every registered key, including reserve keys. Multi-party custody and third-party-supplied keys fall outside the analysis. Protected assets include balances on each network, authorization state, signing keys and the records needed to reconstruct the account. [Specification §10.1](spec/spec-part-04.md#101-assets-and-adversaries)

Within the single-holder model and stated cryptographic and network assumptions, the contracts enforce five core guarantees:

- **Threshold enforcement.** A single key cannot authorize a built-in spend or change the core key set. Two votes from distinct slots and distinct key materials are required for every classical spend, message signature, or classical configuration change, and every slot carries a verified on-chain possession proof on entry ([Specification §10.2](spec/spec-part-04.md#102-guarantees)).
- **Replay and ordering isolation.** Spends bind `chainId`, account, `nonce`, `validUntil`, and `callsHash`; configuration changes bind account, `updateNonce`, operation, slot, subject, and `newSalt` in strict counter order; reserve changes increment `pqEpoch` so roots never repeat ([Specification §5.7](spec/spec-part-02.md#57-signature-domains)).
- **Separate post-quantum authority.** Once `m >= 2` fingerprints exist, classical keys cannot alter or remove them, and every reserve or MIGRA operation verifies the full 256-bit `PQ_ROOT_SLOT` anchor independently of the 192-bit classical commitment. After MIGRA, all classical paths are refused on that network ([Specification §6.2](spec/spec-part-02.md#62-reserve-vector-and-epoch)).
- **Infrastructure containment.** Relayers, bundlers, and paymasters cannot forge signatures, alter batches, or reorder changes; a hostile RPC can misreport state to a client but cannot make the contract execute an unsigned operation ([Specification §10.1](spec/spec-part-04.md#101-assets-and-adversaries)).
- **No privileged backdoor.** No administrator, owner, pause switch, or external registry exists; `GlauxCold` cannot execute calls or move funds; `GlauxChecks` is pure and verified by local recomputation before any state write ([Specification §5.1](spec/spec-part-02.md#51-components-and-addresses)).

### 4.2 Permanent design boundaries and operational trade-offs

Each boundary below is a permanent property of the contract design, not a missing feature:

**No single-key recovery.** With a single key, nothing can be recovered: built-in recovery requires two keys of the same group—either two current classical keys before MIGRA to replace lost classical keys across networks, or two post-quantum reserve keys to authorize MIGRA and spend in post-quantum mode ([Specification §1.3](spec/spec-part-01.md#13-non-goals), [keys left and what can be recovered](client-guidance.md#keys-left-and-what-can-be-recovered)).

- **No core roles, spending limits, or waiting periods.** All three or four classical slots carry equal authority; any two keys of the same group have full power at all times. Spending limits, biometrics, device locks, and guardian delays stay outside the core ([Specification §1.3](spec/spec-part-01.md#13-non-goals)).
- **Single-holder threat model and correlated or third-party keys.** Multi-party custody and keys supplied by third parties sit outside the analysed single-holder threat model. Possession proofs confirm live signing capability at registration, not cryptographic independence between signers; residual quorum assurance for correlated or third-party-supplied keys remains open before external audit ([Specification §10.2](spec/spec-part-04.md#102-guarantees)).
- **Lagging networks, delayed revocation, and equivocation.** Lazy delivery means replaced classical keys and retired fingerprints stay valid on lagging copies until signed updates or certificates reach them. Signing two conflicting changes for the same `updateNonce`, or two certificates or MIGRA messages from the same `pqRoot`, forks copies across networks; clients must journal before signing ([Specification §10.4](spec/spec-part-04.md#104-limits-and-qualification-gates)).
- **Pre-MIGRA classical exposure and per-network MIGRA race (hybrid accounts).** "Post-quantum ready from day one" does not mean quantum-resistant before MIGRA (native `n = 0` accounts have no classical keys and are outside this boundary). Until MIGRA lands on a network, two compromised classical keys—or an attacker who breaks elliptic-curve signatures—can spend funds and rotate classical keys there; MIGRA is a per-network race with no automatic alarm ([post-quantum design](post-quantum.md#declared-risks-operational-limits-and-deferred-proofs)).
- **Reserve size, hardware dependence, and deferred post-quantum proofs.** Accounts with zero or one fingerprint have no post-quantum authority, two fingerprints tolerate no loss, and retiring a sole fingerprint requires adding at least two available fingerprints in one step first. Hardware-backed post-quantum custody requires FIPS 205 SLH-DSA devices, and formal post-quantum proofs remain open ([Specification §6.1](spec/spec-part-02.md#61-reserve-at-creation)).
- **Recovery requires chain history and preserved public artifacts.** Reconstructing state without a project server requires available on-chain events and transaction calldata; pruned RPC logs can block recovery, unpublished off-chain updates cannot be reconstructed if lost, and funds sent before creation can become inaccessible if creation proofs are lost. Send `publishConfig` standalone, never batched ([client guidance](client-guidance.md#9-send-publishconfig-on-its-own)); after a post-MIGRA certificate, read state from `pqRoot()` and `PqChanged` events ([Specification §7.9](spec/spec-part-03.md#79-recovery)).
- **Nonce-less ERC-1271 messages.** Signed ERC-1271 messages leave no on-chain nonce trace and verify before expiry and `MIGRA` whenever both signing slots hold their signed indices and typed key hashes, so clients must present message signing as an authorization; after MIGRA, `isValidSignature` answers only through an admissible post-quantum module ([Specification §7.3](spec/spec-part-03.md#73-message-signatures)).
- **Submitters, gas payment, and RPC trust.** Because the account has no externally owned key, a submitter must send each transaction on the target network (paid in that network's native currency via EntryPoint, paymaster, or batch refund); submitters can censor or delay within `validUntil`, and a hostile RPC can lie about view state ([Specification §10.1](spec/spec-part-04.md#101-assets-and-adversaries)).
- **Network, precompile, commitment width, and ERC-4337 boundaries.** Replay isolation fails across networks sharing a `chainId`; the account trusts each network's `0x100` precompile; binding widths are 160 bits before creation, 192 bits for classical openings after creation, and 256 bits for `PQ_ROOT_SLOT`; creation with fingerprints uses the native path only (ERC-7562 limits); ERC-4337 creation without fingerprints can be griefed once per network; `minCallGas` guards gas budget rather than callee outcome; and copies cap at `2^40 - 1` spends, `65,535` classical changes, and `2^32 - 1` post-quantum or module epochs ([Specification §10.4](spec/spec-part-04.md#104-limits-and-qualification-gates)).
- **Delegated module storage authority.** An installed module or core replacement runs via `DELEGATECALL` with account storage authority outside the eight guarded core slots ([Specification §5.10](spec/spec-part-02.md#510-dispatch-and-standard-interfaces)).

Check [open items after v0.1.0](milestones.md#open-items-after-v010) before relying on a particular network, device, or integration.

### 4.3 Cryptographic assumptions and published cryptanalysis

Security relies on correct EVM execution, the canonical immutable runtimes, conforming signature backends, standard collision and preimage assumptions for Keccak-256 and SHA-256, and EUF-CMA security of P-256, secp256k1, and FIPS 205 SLH-DSA-SHA2-128s under proper hedged signer entropy and bounded per-key signing workloads ([Specification §3](spec/spec-part-01.md#3-assumptions)).

The 2026 cryptanalysis and vulnerability reports cited below do not target the primitives glaux uses (P-256, secp256k1, SHA-256, Keccak-256 and FIPS 205 SLH-DSA-SHA2-128s):

- A reported attack ([NIST pqc-forum, 2026-07-28](https://groups.google.com/a/list.nist.gov/g/pqc-forum/c/2r2u6SbHun4/m/0_I2KOZ_CQAJ), accessed 2026-12-01) roughly halves the lattice-reduction block size needed to recover an equivalent HAWK private key, and HAWK was withdrawn from NIST's additional signature standardisation process on 2026-07-29 ([HAWK](https://hawk-sign.info/), accessed 2026-12-01). The pqc-forum post states that the result does not affect Falcon, ML-DSA or other lattice-based schemes.
- An evaluation of X.509, JWT and SAML libraries reported a previously unknown SSL library vulnerability involving cryptographic misuse ([arXiv 2606.26933, 2026-06-25](https://arxiv.org/abs/2606.26933), accessed 2026-12-01). Such results are implementation findings.

Implementation findings of this kind are a reason for strict codec and verifier testing next to a conservative choice of primitives. The known quantum threat to elliptic curves remains the reason for MIGRA.

---

## 5. Architecture and design

### 5.1 Immutable three-contract core and account clones

The canonical design uses deterministic CREATE2 through NICK, fixed salts, reproducible bytecode, and constructor pins. The pre-canonical manifest records the frozen core DAG and its [four Tier 1 testnet deployments](multichain.md#live-tier-1-testnets-v060-pre-canonical-candidate-canonical-false). Historical Sepolia receipts identify the v0.4.0 DAG. Given the same infrastructure, bytecode, and initial configuration, the account address is the same on every eligible network. [Specification §5.1](spec/spec-part-02.md#51-components-and-addresses), [deployment evidence](evidence.md#v060-pre-canonical-candidate)

The build pins `solc` 0.8.28 (legacy pipeline, optimizer enabled at 10,000 runs, `bytecode_hash = "none"`, EVM version `prague`) for the account contracts and `solc` 0.8.21 for the vendored software P-256 verifier, with Foundry 1.7.1 and Python 3.12. Because compiler settings enter every deterministic address, a code-hash lock in CI fails the build if any component's bytecode hash changes without updating the lock ([Specification §5.1](spec/spec-part-02.md#51-components-and-addresses)).

The immutable core separates verification, cold paths, and execution to keep each deployment within EIP-170. The frozen v0.6.0 core runtimes are `GlauxAccount` 22,956 B, `GlauxChecks` 21,687 B, `GlauxCold` 20,794 B, and `GlauxEntry` 6,250 B. [Candidate size evidence](evidence.md#candidate-contract-sizes)

| Component | Role | Mutability and trust boundary |
|---|---|---|
| `GlauxAccount` | Account core: dispatcher, hot paths, batch execution, built-in post-quantum spend | Immutable; reached by `DELEGATECALL` from each clone; binds `GlauxCold` and `GlauxChecks` by code hash in its constructor |
| `GlauxCold` | Cold runtime for infrequent core transitions: classical configuration blocks (including `OP_SET_MODULE = 5`), certificates, MIGRA, `pqSetModule`, `publishConfig`, staged `updateAndSpend`, native `n = 0` birth and post-quantum birth proofs, upgrade authorization, and scheme classification. | Immutable, reached via the fixed cold delegation helper. |
| `GlauxChecks` | Stateless checks contract: parsing, digests, quorum and signature predicates, sole SLH-DSA driver in the core | Immutable; the core invokes it via `STATICCALL`; its ERC-1271 relay (`relaySignature`) makes a static callback to `caller()`; no storage access, logs, `CALL`, `DELEGATECALL`, or fund exits |
| `GlauxEntry` | Stateless entry contract: atomic creation inside first operation, ERC-4337 factory, designed as ERC-6492 factory target (verified locally since `v0.3.0`; external public-network verifiers open) | Immutable; no storage, no caller restriction |
| Account clone | 52-byte EIP-1167 minimal proxy with immediate return on empty calldata | Immutable per account; `CREATE2` salt is the initial configuration commitment |
| `P256SoftVerifier` | Deterministic software P-256 verifier (vendored MIT verifier) | Immutable; fallback when precompile `0x100` is absent |
| `GlauxSlhVerifier` | Stateless Pure SLH-DSA-SHA2-128s verifier (FIPS 205, SHA-256 precompile only) | Immutable; called exclusively by `GlauxChecks` |

Deployment follows a strict, permissionless dependency order on any network: `GlauxSlhVerifier` and `P256SoftVerifier`, then `GlauxChecks`, then `GlauxCold`, then `GlauxAccount`, then `GlauxEntry`. The constructors of `GlauxChecks`, `GlauxCold`, and `GlauxAccount` each require `EXTCODEHASH(P256SoftVerifier) == P256_SOFT_HASH`, the hash of the vendored verifier runtime. `GlauxChecks`'s constructor verifies both `EXTCODEHASH(P256SoftVerifier) == P256_SOFT_HASH` and `EXTCODEHASH(GlauxSlhVerifier) == SLH_VERIFIER_HASH`, the hash of the `GlauxSlhVerifier` runtime. `GlauxCold`'s constructor additionally verifies `EXTCODEHASH(GlauxChecks)`, and `GlauxAccount`'s constructor verifies both `EXTCODEHASH(GlauxCold)` and `EXTCODEHASH(GlauxChecks)`, all against compile-time literals. These checks run only at construction and add no runtime bytecode. Consequently, no core contract can be deployed against a substitute P-256 verifier, `GlauxCold` cannot be deployed before `GlauxChecks`, and `GlauxAccount` cannot be deployed before both are present with their exact canonical runtimes ([Specification §5.1](spec/spec-part-02.md#51-components-and-addresses)). Anyone can publish the release manifest on a new network without permission from the author.

#### Account core (`GlauxAccount`)

`GlauxAccount` exposes 13 public ABI functions and 11 compact selectors, including `isPqMode()` and the compact upgrade channel. The core declares 8 custom errors and 8 events (`Executed`, `KeyChanged`, `PqChanged`, `Migrated`, `Upgraded`, `ModuleChanged`, `Configured`, `Discover`). [Specification §5.10](spec/spec-part-02.md#510-dispatch-and-standard-interfaces)

`GlauxAccount` handles the built-in classical hot paths without calling `GlauxCold` or `GlauxChecks` ([Specification §4.1](spec/spec-part-01.md#41-measurement-method)). These include ordinary classical spending, the final spend phase of `updateAndSpend`, classical ERC-4337 and ERC-1271 checks, `decodeValidation`, and hybrid creation without fingerprints. `publishConfig` runs in `GlauxCold`. The module route for ERC-1271 uses a static relay through `GlauxChecks`.

`GlauxAccount` is the only contract in the core that holds `LOCK` and executes signed `CALL` batches. It also executes the entire built-in post-quantum spend (`SEL_PQ_SPEND`) directly—calling `GlauxChecks` once via `STATICCALL` and never entering `GlauxCold`—so that the post-migration emergency fallback avoids an extra delegate hop ([Specification §4.1](spec/spec-part-01.md#41-measurement-method)).

#### Cold runtime (`GlauxCold`)

The constructor-pinned cold runtime runs infrequent core operations, including both upgrade tags. Any authorized replacement core is stored separately. [Specification §5.1](spec/spec-part-02.md#51-components-and-addresses)

The boundary enforces these constraints ([Specification §5.1](spec/spec-part-02.md#51-components-and-addresses)):

- `GlauxCold` has only a `payable` `fallback`, no ABI selectors of its own, and checks `address(this) != SELF` first so direct calls always revert with `BadState()`.
- Its runtime bytecode contains no `CALL`, `CALLCODE`, `DELEGATECALL`, `SELFDESTRUCT`, `CREATE`, `CREATE2`, `TLOAD`, `TSTORE`, `BALANCE`, `SELFBALANCE`, or `ORIGIN` opcodes. It cannot transfer funds, run user batches, or delegate to external code.
- Its only outgoing calls are `STATICCALL`s to `GlauxChecks`, to the P-256 software verifier and precompiles (`0x01`, `0x02`, `0x100`) for classical quorum checks inside conservative reserve additions, and to `address(this).initHash()` to read the clone creation hash.
- For combined update-and-spend, `GlauxCold` stages all `k` undelivered configuration blocks in memory without writing storage and returns the staged state word, staged post-quantum root, and calldata cursor to `GlauxAccount`. `GlauxAccount` re-applies the full spend state guard (`LOCK` included), writes the updated root if changed, and executes the final spend atomically ([Specification §5.1](spec/spec-part-02.md#51-components-and-addresses)).

#### Checks contract (`GlauxChecks`)

`GlauxChecks` computes pure verification predicates for the cold paths and for built-in post-quantum spending. It implements the core's sole `PqPair` authentication predicate and sole SLH-DSA verifier driver; neither `GlauxAccount` nor `GlauxCold` calls `GlauxSlhVerifier` directly ([Specification §5.1](spec/spec-part-02.md#51-components-and-addresses)).

Its runtime bytecode contains no storage or transient-storage opcodes, no log opcodes, and no `CALL`, `DELEGATECALL`, `CREATE`, or `SELFDESTRUCT` opcodes. Every port rejects ETH value. Its only outgoing calls are `STATICCALL`s to its immutable `GlauxSlhVerifier`, its immutable `P256SoftVerifier`, and precompiles `0x01`, `0x02`, and `0x100`. Because `GlauxChecks` runs via `STATICCALL` from the clone's execution frame, `CALLER` inside `GlauxChecks` is always the clone address, which it uses directly for account-bound digest wrapping, EIP-712 domains, and `CREATE2` checks ([Specification §5.1](spec/spec-part-02.md#51-components-and-addresses)).

**Custody rule.** `GlauxChecks` is never the sole authority for any value written to storage or emitted in an event. After every successful `STATICCALL` to `GlauxChecks`, the calling runtime (`GlauxCold`, or `GlauxAccount` for built-in post-quantum spend) re-reads the signed calldata bytes with its own codec parsers, recomputes the derived digests, roots, commitments, or event records locally, and checks exact equality against the returned words—reverting with `BadState()` on any discrepancy before writing storage, emitting events, or executing calls ([Specification §5.1](spec/spec-part-02.md#51-components-and-addresses)).

### 5.2 Keys, threshold, configuration commitment, and state layout

A hybrid account starts with three or four classical key slots (`n` in `{3, 4}`). Any two distinct slots form a quorum (`threshold = 2`); no operation can reduce a hybrid account to two slots or expand it to five. A native account starts with `n = 0` classical slots and `m` in `2..4` post-quantum fingerprints; any two distinct current reserve keys form its quorum, and no operation ever adds a classical slot to it ([Specification §5.8](spec/spec-part-02.md#58-atomic-creation-with-full-proofs)).

Four classical key types are specified in a closed list ([Specification §5.2](spec/spec-part-02.md#52-key-types)):

1. **Raw P-256 (`P256_RAW`, 64-byte public key `x || y`):** Verified via the network P-256 precompile at `0x100` (EIP-7951 on Ethereum, RIP-7212 on rollups). A precompile call counts as valid only if it returns exactly 32 bytes equal to `1`. Otherwise the account probes `0x100` with a known valid vector and, only if `0x100` accepts it, probes again with the lowest digest bit flipped. `0x100` counts as present only if it accepts the first probe and refuses the second; otherwise `P256SoftVerifier` decides ([Specification §5.2](spec/spec-part-02.md#52-key-types)).
2. **WebAuthn P-256 (`P256_WEBAUTHN`, 64-byte public key `x || y`):** Designed for passkeys and FIDO2 security keys. Instead of parsing JSON on chain, the account reconstructs `clientDataJSON` as `{"type":"webauthn.get","challenge":"<base64url(d)>",` followed by the supplied trailing fields and `}`, requires both user-presence and user-verification flags (`0x05`), caps `authenticatorData` at 37–255 bytes and total `clientDataJSON` at 2,048 bytes, and ignores `rpIdHash` and `signCount` ([Specification §5.2](spec/spec-part-02.md#52-key-types)).
3. **Raw secp256k1 (`SECP256K1_RAW`, 20-byte non-zero address):** Compact EIP-2098 signatures (`r || vs`) with low-`s` enforcement verified via `ecrecover` ([Specification §5.2](spec/spec-part-02.md#52-key-types)).
4. **secp256k1 with EIP-712 envelope (`SECP256K1_EIP712`, 20-byte non-zero address):** Designed for software and hardware wallets that do not sign raw glaux digests. Each signer signs a flat, readable EIP-712 struct for its role under domain `name = "Glaux"`, `version = "1"`, `verifyingContract = account`, with no `chainId` in the domain so a signed key change works across networks. The structs are `GlauxBirth` for creation proofs, `GlauxConfig` for incoming candidates, and `GlauxConfigVote`, `GlauxModuleConfigVote`, `GlauxReserveConfigVote`, `GlauxSpendVote`, `GlauxUserOpVote`, and `GlauxMessageVote` for current voters. Spend and message votes carry `chainId` as a struct field, and user-operation votes bind it through `userOpHash` ([Specification §5.2](spec/spec-part-02.md#52-key-types), [client guidance](client-guidance.md#readable-typed-data-for-key-type-4)).

Any mix of the four types is permitted, including all keys of the same type. One physical key cannot occupy two slots or vote twice, even across sibling types on the same curve (`P256_RAW` vs `P256_WEBAUTHN`, or `SECP256K1_RAW` vs `SECP256K1_EIP712`): creation checks all pairs of key material, key replacements and additions check the candidate against both sibling slot hashes of every other slot, and spending checks that the two revealed signing materials differ before invoking any signature verifier. Signature malleability on P-256 is accepted intentionally because no signature byte is ever used as an identifier; replay is closed exclusively by counters and domains ([Specification §5.2](spec/spec-part-02.md#52-key-types)).

#### Per-slot vote binding and signing domains

Every base operation digest is account-wrapped as `wrap_A(structHash) = keccak256(0x19 || 0x00 || account || structHash)` across a closed set of distinct, fixed typehashes ([Specification §5.7](spec/spec-part-02.md#57-signature-domains)). Whenever two current classical keys vote on an operation (native spend, configuration change, ERC-4337 user operation, or ERC-1271 message; core upgrades take two SLH-DSA reserve signatures instead), each voter signs a per-slot vote rather than the raw base digest (a `SECP256K1_EIP712` voter signs the readable struct for its role, which carries the same fields plus `voterIndex` and `voterSlotHash`):

```text
vote_A(d_F, i, h) = wrap_A(keccak256(abi.encode(VOTE_TYPEHASH, d_F, uint8(i), h)))
```

where `i` is the voter's slot index and `h` is the authenticated pre-state `slotHash` of that slot. Candidate keys in `REPLACE` and `ADD`, as well as creation proofs (`GlauxBirth`, `GlauxBirthPq`) and post-quantum proofs (`GlauxPqCertKey`, `GlauxPqReserveKey`), use dedicated role-specific digests so registration proofs never double as spend or configuration votes ([Specification §5.7](spec/spec-part-02.md#57-signature-domains)).

Spend, ERC-4337, ERC-1271, and post-quantum spend digests bind `chainId` (directly or via `userOpHash`) and a mandatory non-zero `validUntil` expiry. Creation proofs, configuration changes, post-quantum certificates, MIGRA and post-quantum module changes omit `chainId` and expiry so that one signed artifact remains valid on every current and future network ([Specification §5.7](spec/spec-part-02.md#57-signature-domains)).

#### Configuration commitment and storage layout

The account does not store its key list in storage. Instead, it commits to the entire configuration through a tagged hash tree ([Specification §5.3](spec/spec-part-02.md#53-configuration-commitment)):

```text
slotHash(kind, key) = keccak256(uint8(kind) || key)
keyId               = keccak256(slhPublicKey)                       // 0 = empty position
pqRoot              = 0                                             // if all 4 keyIds are 0 (pqEpoch == 0)
                    = keccak256(0x12 || uint32(pqEpoch) || keyId[0..3])   // otherwise (pqEpoch >= 1)
X                   = keccak256(0x11 || pqRoot || salt)             // salt == 0 at creation
c                   = keccak256(0x10 || uint8(n) || slotHash[0..n-1] || X)      // hybrid, n in {3, 4}
c                   = keccak256(0x10 || uint8(0) || module || moduleCodeHash
                                || initPolicyHash || X)                       // native, n = 0
```

A native commitment binds the optional initial module triple into the address; an all-zero triple means no module.

Tags `0x10`, `0x11`, and `0x12` lie outside the key-type range `1..4`, separating preimages across levels ([Specification §5.3](spec/spec-part-02.md#53-configuration-commitment)). At creation, `salt` is zero. Recomputing `c` requires the reserve vector and either the ordered classical slots for a hybrid birth or the initial module triple for a native birth. Every subsequent classical configuration change commits a fresh signed `newSalt`.

The core uses eight storage slots: a state slot, the PQ root, a publication key, two pairs of module and scheme slots, and the initialization policy slot. The module return guard checks all eight ([Specification §5.4](spec/spec-part-02.md#54-state-word)):

- **`STATE_SLOT` (packed 256-bit state word):** bits `[0, 40)` hold the 40-bit spend `nonce` (shared across classical and post-quantum spends, max `2^40 - 1`); bits `[40, 56)` hold the 16-bit `updateNonce` (max `65,535`); bits `56..60` hold flags `MODE_PQ`, `LOCK`, `ROTATED`, `UPGRADED`, and `ANCHORED`; bits `[61, 64)` are reserved zeros; bits `[64, 256)` hold `commitmentHigh`, the upper 192 bits of `c`. A hybrid birth sets `ANCHORED | ROTATED`; a native `n = 0` birth sets `ANCHORED | MODE_PQ` with `ROTATED` clear and `commitmentHigh == 0`, so no curve opening matches it. Every counter checks for `Overflow()` before incrementing.
- **`PQ_ROOT_SLOT` (full 256-bit post-quantum anchor):** stores `pqRoot` in full from initialization onward. `ANCHORED` distinguishes an initialized zero root from an uninitialized clone. Ordinary classical spending and built-in classical ERC-1271 checks never read `PQ_ROOT_SLOT`; every configuration, reserve, certificate, `MIGRA`, post-quantum spend, and `publishConfig` path checks the full 256-bit anchor so a collision in the 192-bit `commitmentHigh` cannot swap the reserve ([Specification §5.3](spec/spec-part-02.md#53-configuration-commitment)).
- **`PUBLISHED_SLOT`:** stores `(1 << 48) | (updateNonce << 32) | pqEpoch` so permissionless `publishConfig` emits `Configured` at most once per `(updateNonce, pqEpoch)` state on each network copy ([Specification §5.4](spec/spec-part-02.md#54-state-word)).
- **`MODULE_SLOT` and `MODULE_HASH_SLOT`:** store the active module address packed with its 32-bit `moduleEpoch`, and its expected `extcodehash`. After a core upgrade these slots identify the core replacement. `PQ_SCHEME_SLOT` and `PQ_SCHEME_HASH_SLOT` carry the separate scheme record. [Specification §5.4](spec/spec-part-02.md#54-state-word)
- **`INIT_POLICY_SLOT`:** stores the `initPolicyHash` of the current module installation. Native birth, `OP_SET_MODULE`, MIGRA, and `pqSetModule` write it together with the module record. The first core upgrade clears it on a classical copy and preserves it in `MODE_PQ`.

### 5.3 Creation, spending, lazy delivery, recovery, and standard interfaces

**Atomic creation inside the first transaction.** On the native path, `GlauxEntry` receives `c`, `birthLen`, the `BirthSegment` (`HashOpening`, one classical possession signature per slot, and one SLH-DSA possession signature per non-zero fingerprint), and optional `accountCallData`. It deploys the 52-byte clone via the deterministic deployment proxy if absent, calls `initialize` if `ANCHORED` is not yet set, and forwards `accountCallData` with `msg.value` in one `CALL`. Hybrid initialization enforces exact grammar, zero creation salt, canonical epoch (`0` if `m = 0`, `1` if `m > 0`), `CREATE2` address match against full `c`, non-zero secp256k1 addresses, pairwise distinct key materials across sibling types, all classical creation proofs, and all post-quantum creation proofs before writing `PQ_ROOT_SLOT` and `STATE_SLOT` (setting both `ANCHORED` and `ROTATED`), emitting `Configured`, and then emitting one `Discover(slotHash)` per active slot ([Specification §5.8](spec/spec-part-02.md#58-atomic-creation-with-full-proofs)). A native `n = 0` `BirthSegment` instead carries a post-quantum opening, zero salt, the initial module triple, and one SLH-DSA possession proof for each of two to four fingerprints. Its initialization writes `PQ_ROOT_SLOT`, `ANCHORED | MODE_PQ`, and the module record with `INIT_POLICY_SLOT`, then emits `Configured` (with `n = 0`) and `Migrated`, and no `Discover`. On this native base account, `MIGRA` reverts with `BadState` and `publishConfig` cannot match a classical opening because `ROTATED` is clear. Any failure reverts the entire transaction.

**Native batched spending.** A native spend verifies `ANCHORED` and clear `LOCK`/`MODE_PQ`/`UPGRADED`, checks `block.timestamp <= validUntil`, opens the configuration commitment (revealing the two signing slots and passing the remaining slots as 32-byte hashes plus opaque `X`), verifies two slot-bound votes from distinct key materials, increments `nonce` while setting `LOCK`, executes up to 255 plain `CALL`s (never `DELEGATECALL`), clears `LOCK`, and emits anonymous `Executed(d)`. Before each `CALL`, the account checks that remaining gas—after subtracting a bytecode-fixed overhead bound and applying the EVM 63/64 forwarding rule—still provides at least the call's signed `minCallGas`, reverting with `BadState()` otherwise. A submitter fronts the transaction fee in the network's native currency. The signed batch can include an ordinary call that refunds the submitter in that currency. The account has no dedicated gas-refund mechanism. Any signed but unsubmitted spend can be cancelled by executing another spend (even a zero-call spend) with the same nonce ([Specification §5.6](spec/spec-part-02.md#56-compact-calldata-format)).

**Lazy delivery across networks.** Configuration changes (`REPLACE`, `ADD`, `REMOVE`, conservative `INIT_RESERVE`, and `OP_SET_MODULE = 5`) omit `chainId` and expiry and increment `updateNonce` strictly by one. `OP_SET_MODULE` is accepted only through standalone `config`; inside `updateAndSpend` it reverts with `BadEncoding()`. Two current keys authorize adding or removing the fourth key; addition also requires a possession proof from the incoming key. On a lagging network, `SEL_UPDATE_SPEND` applies `k` undelivered change blocks in order through `GlauxCold` and then executes the final spend against the resulting state in one transaction. Anyone holding the signed change blocks can deliver them without holding any key. Until delivery reaches a lagging network, the old keys remain valid there ([Specification §7.4](spec/spec-part-03.md#74-key-replacement-and-deferred-delivery)).

**Recovery from chain data.** With two valid keys of the same group, the holder replaces lost classical keys or migrates via MIGRA and delivers the signed change across networks without the original app's history or a project server ([Specification §7.9](spec/spec-part-03.md#79-recovery)). Clients locate classical candidates via `Discover(bytes32 indexed slotHash)` and authenticate code, `ANCHORED` set and both `MODE_PQ` and `UPGRADED` clear, and signed calldata at a pinned block ([client guidance](client-guidance.md#12-verify-discover-candidates-before-trusting-them)), send `publishConfig` standalone for deduplicated `Configured` snapshots ([client guidance](client-guidance.md#9-send-publishconfig-on-its-own)), and reconstruct post-MIGRA reserves from `Configured` and `PqChanged` events verified against `pqRoot()`.

**ERC-4337, ERC-1271, ERC-6492, and receiving.** `GlauxAccount` fixes EntryPoint v0.7 (`0x0000000071727De22E5E9d8BAf0edAc6f37da032`) as a constant; if networks abandon that EntryPoint, the native path remains unaffected. On ERC-4337, the bundler submits the outer transaction and fronts its gas. EntryPoint uses the account's or the paymaster's deposit for the required prefund. At the prefund step, an anchored account attempts to send any nonzero `missingAccountFunds` from its native balance to EntryPoint and ignores the call result. The built-in classical checks in `validateUserOp` and `isValidSignature` catch compact parsing and verification failures through a static self-call to `decodeValidation`. An anchored account can still route a failed classical ERC-1271 check to an admissible module through the static relay. Each built-in classical ERC-4337 operation encodes `expectedConfig` and `expectedUpdateNonce` inside `op.callData` (covered by `userOpHash`); `glaux.execute4337WithCallGas` rechecks both before executing any call so a key rotation inside the same bundle revokes later operations validated on the old keys. `GlauxEntry` intentionally omits a `senderCreator` check (declared deviation from ERC-4337 factory guidance) because that check would neither stop clone front-running through the deterministic deployment proxy nor allow native creation and ERC-6492 simulation. Receiving ETH with empty calldata returns immediately inside the 52-byte clone so 2,300-gas `transfer()`/`send()` calls succeed; ERC-721, ERC-1155, and ERC-777 receive hooks are stateless, never read `LOCK`, and never register in ERC-1820 ([Specification §5.9](spec/spec-part-02.md#59-receiving-assets)).

### 5.4 Post-quantum reserve with hash-based signatures

glaux is **post-quantum ready from day one**: fingerprints of hash-based post-quantum keys enter the account address at creation so the holder can later move the account to post-quantum keys only, with no server and no change of address. This does **not** mean the account is quantum-resistant before MIGRA: until MIGRA executes on a given network, spending uses classical elliptic-curve signatures, and whoever breaks those signatures first can spend and rotate classical keys on that network. No proven quantum resistance is claimed; formal post-quantum proofs (including quantum random oracle model analysis) remain deferred post-release roadmap work ([Specification §3](spec/spec-part-01.md#3-assumptions)).

The reserve uses **Pure SLH-DSA-SHA2-128s** from final NIST FIPS 205, with an empty context string and the exact 32-byte digest as the signed message—no external prehash and no caller-selectable mode. Each public key is 32 bytes, each signature is 7,856 bytes, and a two-key pair occupies 15,778 bytes. `GlauxSlhVerifier` relies only on the SHA-256 precompile. Draft parameter sets without test vectors (such as SLH-DSA-SHA2-128-24), on-chain ML-DSA fingerprints at creation (whose verification exceeds per-transaction gas caps), and draft-EIP schemes are excluded from the reserve ([Specification §6.1](spec/spec-part-02.md#61-reserve-at-creation)).

The reserve holds four independent positions (`keyId[0..3]`, each `keccak256(pk)` or `0`) plus a 32-bit monotonic `pqEpoch` ([Specification §5.3](spec/spec-part-02.md#53-configuration-commitment)):

- **Zero overhead on ordinary spending.** Every classical spend carries only the opaque 32-byte hash `X`, never reads `PQ_ROOT_SLOT`, and performs zero post-quantum verification ([Specification §5.3](spec/spec-part-02.md#53-configuration-commitment)).
- **Separate governance.** Post-quantum authority (`PqPair`) requires two distinct non-zero fingerprints (`a < b`, `keyId[a] != keyId[b]`, `keccak256(pk) == keyId`, and two valid SLH-DSA signatures). Three or four fingerprints tolerate losing one post-quantum key; exactly two fingerprints leave no redundancy if one is lost; zero or one fingerprint is permitted at creation with declared reduced protection and no post-quantum authority ([Specification §6.1](spec/spec-part-02.md#61-reserve-at-creation)).
- **Conservative addition below quorum.** Only while fewer than two fingerprints exist (`m < 2`), two current classical keys may execute `INIT_RESERVE` to add fingerprints strictly into empty positions, each accompanied by an on-chain SLH-DSA possession proof (`GlauxPqReserveKey`). Existing fingerprints can never be removed, moved, or replaced by classical keys. Once `m >= 2`, `INIT_RESERVE` closes permanently, even if post-quantum keys are later lost ([Specification §6.2](spec/spec-part-02.md#62-reserve-vector-and-epoch)).
- **Deferred post-quantum certificates.** From `m >= 2` onward, only a certificate signed by two current post-quantum keys (`GlauxPqCert`, binding `oldPqRoot` and `newPqRoot`, no `chainId`, no expiry) can change the reserve. Every new fingerprint not present in the previous vector must include its own on-chain SLH-DSA possession proof (`GlauxPqCertKey`), and any result with fewer than two distinct fingerprints is rejected so the reserve cannot be switched off by signature. Because `pqEpoch` increments on every change, roots never repeat and old certificates cannot replay. A user can sign a certificate once when replacing a device, store it off the signing device, and defer on-chain delivery until MIGRA, chaining multiple certificates in order when needed. Because transport openings are separate from signed authorizations, clients can rebuild classical openings for a standalone certificate without re-signing, while certificates carried inside MIGRA or after MIGRA use `PqOpening` and do not depend on the classical commitment at all ([Specification §6.3](spec/spec-part-02.md#63-deferred-post-quantum-certificate)).

### 5.5 Migration (MIGRA), post-migration operation, and code updates

**User-decided MIGRA.** Only the holder triggers MIGRA, by signing `GlauxMigra(pqRoot, module, moduleCodeHash, initPolicyHash)` with two current post-quantum reserve keys from any conforming client. The contract reads no external signal, has no administrator switch, and implements no automatic "quantum canary". MIGRA can carry zero to four undelivered certificates in its prefix, verifies them and the final `PqPair` against the full `PQ_ROOT_SLOT` using `PqOpening`, sets `MODE_PQ` irreversibly, and optionally records an initial post-quantum module, code hash, and initialization policy hash—even if that module's code is not yet deployed on that network ([Specification §6.4](spec/spec-part-02.md#64-migra)).

Three properties make MIGRA resilient under curve compromise ([Specification §6.4](spec/spec-part-02.md#64-migra)):

1. It uses neither `ecrecover` nor the `0x100` P-256 precompile, so it still executes after a network upgrade removes classical signature precompiles.
2. It ignores the classical commitment, so an attacker who controls classical keys and rotates them cannot invalidate a signed MIGRA.
3. It carries no `chainId`, so anyone holding the signed payload can deliver it on every network—including networks where the holder has no gas.

Once MIGRA lands on a network, the account keeps its address and assets, and every classical-signature path (spending, configuration changes, and classical ERC-4337 and ERC-1271 verification) is permanently refused on that network; ERC-4337 and ERC-1271 then answer only through an admissible post-quantum module and otherwise fail ([Specification §6.4](spec/spec-part-02.md#64-migra)).

**Built-in post-quantum spending and optional module.** From native birth or after MIGRA, built-in post-quantum spending (`SEL_PQ_SPEND`) with two SLH-DSA signatures runs in `GlauxAccount` while `UPGRADED` is clear. It shares the spend `nonce`, `LOCK`, and per-call gas guard and binds the current `pqRoot`. After core replacement sets `UPGRADED`, `GlauxAccount` routes `SEL_PQ_SPEND` to replacement core `A`. If `A` is unavailable, `SEL_PQ_SPEND` reverts with `NoModule()`. Eligible tag `0x01` calls can still reach an admissible post-quantum scheme module `B`. Because SLH-DSA verification is costly for daily payments, two post-quantum keys can install, replace, or remove an optional post-quantum module (MIGRA or `SEL_PQ_MODULE` with monotonic `moduleEpoch`, no `chainId`) to adopt the cheapest qualified everyday post-quantum scheme of the time—for example, a future precompile-backed ML-DSA verifier. While `UPGRADED` is clear, non-empty unknown calldata at any call value forwards via `DELEGATECALL` to the module only when the account is anchored, either `LOCK` is clear or the caller is the account itself, the module has non-empty code, live `extcodehash(module)` equals `MODULE_HASH_SLOT`, and the code does not begin with `0xef01` in `v0.15.0`. A delegation indicator's hash identifies the indicator itself. In base PQ mode, ERC-4337 (validation via `validateUserOp` and execution via a module selector in `callData`, with `ANCHORED` set and `LOCK` clear) and ERC-1271 (`isValidSignature` with `ANCHORED` set, including callbacks while `LOCK` is set) delegate to the same admissible module; without one, they return `1`, revert with `NoModule()`, and return `0xffffffff` respectively, while `decodeValidation` rejects classical verification modes `1` and `2` and `SEL_PQ_SPEND`, `SEL_PQ_CERT`, `SEL_PQ_MODULE`, and `SEL_PUBLISH` remain served by the immutable core. On return from a base-core module call, `GlauxAccount` checks all eight guarded words. Only the low 40 spend nonce bits may advance, by at most 255 and only on unlocked entry. A violation reverts with `BadState()`. The module retains access to other storage and can move funds while installed ([Specification §6.5](spec/spec-part-02.md#65-spending-after-migra)).

**Core upgrade channel.** The frozen `v0.6.0` core lets two distinct current SLH-DSA reserve keys authorize a single replacement core at the same account address. The signed authorization binds the destination, exact runtime hash, increasing epoch, expiry, full PQ root, and account. The destination must return the expected layout sentinel. Each upgrade replaces the previous target. Canonical deployment and replacement core qualification remain pending. [Specification §8](spec/spec-part-03.md#8-code-upgrades)

---

## 6. Primitives

The 22 primitives below are the building blocks of glaux. Each entry summarizes how the mechanism works, its guarantees and boundaries, and its status on the frozen `v0.6.0` core. glaux uses known techniques, combines known elements, and implements published standards; for the full standalone catalogue, prior-art classifications, public precedents, and cost posture, see [`docs/primitives.md`](primitives.md).

### 6.1 Same address on every EVM network, by construction

- **Mechanism and guarantees.** In the canonical deployment design (canonical salts remain unpublished), glaux uses deterministic `CREATE2` deployment through the deterministic deployment proxy with fixed published salts, network-independent constructors, reproducible bytecode locked by code hash, and a zero creation salt ([Specification §5.1](spec/spec-part-02.md#51-components-and-addresses)). Identical keys and fingerprints yield the same address on every eligible EVM network, independent of who pays for creation and without any secret salt whose loss would lock the account.
- **Limits.** A network works only after canonical dependencies are deployed and qualified there; no network is qualified yet. Before a clone exists on a network, configuration binding is the 160-bit address; networks reusing a `chainId` are not isolated from each other; funds sent before creation can become inaccessible if creation proofs can no longer be produced ([Specification §5.8](spec/spec-part-02.md#58-atomic-creation-with-full-proofs)).
- **Status.** Implemented since `v0.1.0`; network qualification and canonical deployment are post-release items ([`docs/milestones.md`](milestones.md#open-items-after-v010)).

### 6.2 Account creation without a root key

- **Mechanism and guarantees.** The protocol requires no master seed phrase. Deploying the clone grants no authority. Initialization checks the address commitment and a possession proof for every classical key and every nonzero reserve fingerprint. The creation proofs omit chain ID and expiry. On an eligible network, `GlauxEntry` can deploy the clone, initialize it and forward the first operation in one transaction. [Specification §5.8](spec/spec-part-02.md#58-atomic-creation-with-full-proofs)
- **Limits.** A submitter must send each transaction; the account can bear the gas cost in the target network's native currency through the ERC-4337 EntryPoint (unless a paymaster pays) or via a refund call in a native batch, with no cross-network gas payment. Creation with post-quantum fingerprints uses the native path only because SLH-DSA proof size and verification cost exceed ERC-7562 mempool rules, so a sender fronts the gas and the first operation can carry a refund. ERC-4337 creation without fingerprints can be griefed at most once per network by front-running deployment. Possession proofs do not establish signer independence ([Specification §10.2](spec/spec-part-04.md#102-guarantees)).
- **Status.** Creation with and without post-quantum fingerprints is included since `v0.1.0`.

### 6.3 Any two of three or four equal keys

- **Mechanism and guarantees.** The hybrid core uses a fixed two-of-three or two-of-four threshold of equal keys. Every built-in classical spend and classical configuration change requires two valid signatures from two different slots, with no roles and no waiting periods. Operations reveal the two signing keys and pass non-signing slots as hashes; the contract rejects duplicate key material across slots and across sibling types of the same curve ([Specification §5.2](spec/spec-part-02.md#52-key-types)). An optional module can grant separate spending authority, such as a capped operating key in `GlauxPqPolicyModule`.
- **Limits.** Two stolen classical keys can spend and rotate classical keys. Independence of two signatures from correlated or third-party keys remains an open assurance item, and the threat model assumes one holder of all keys ([Specification §3](spec/spec-part-01.md#3-assumptions)).
- **Status.** Included since `v0.1.0`; external audit and residual correlated-key assurance sit in [`docs/milestones.md`](milestones.md#open-items-after-v010).

### 6.4 Free choice of key hardware: four key types

- **Mechanism and guarantees.** glaux uses mixed key types under one threshold. Each slot holds one of four inline-verified types: `P256_RAW`, `P256_WEBAUTHN`, `SECP256K1_RAW`, or `SECP256K1_EIP712`, in any mix ([Specification §5.2](spec/spec-part-02.md#52-key-types)). This covers device secure elements, passkeys and FIDO2 keys (requiring UP and UV flags), client software keys, and software or hardware wallets via the chain-agnostic EIP-712 envelope, without deploying per-key signer contracts.
- **Limits.** The list of classical key types is closed; no path adds a new classical key type to an existing account. Two Safari passkey rows (MacBook Pro and iPhone 15 Pro) are `founder-verified` for WebAuthn only; the other six matrix rows—including Chrome, Android, YubiKey, Ledger, Trezor, and RP ID survival—remain `untested` ([device testing](device-testing.md#hardware-qualification-matrix)). Hardware-backed post-quantum custody requires devices able to hold FIPS 205 SLH-DSA keys ([Specification §9](spec/spec-part-03.md#9-device-compatibility)).
- **Status.** All four verifiers are included in `v0.1.0`; commercial device and passkey compatibility sits in [`docs/milestones.md`](milestones.md#open-items-after-v010).

### 6.5 Optional fourth key

- **Mechanism and guarantees.** glaux uses quorum-authorized key addition with an incoming possession proof. An account created with three keys can activate a fourth slot of equal power at any time via `ADD` and remove it via `REMOVE` without touching post-quantum fingerprints ([Specification §5.6](spec/spec-part-02.md#56-compact-calldata-format)). Two current keys authorize adding or removing the fourth key; addition also requires a possession proof from the incoming key. The threshold stays two, so a four-key account tolerates losing two classical keys; no operation takes the account to two or five keys.
- **Limits.** Two stolen keys can still spend in a four-key account. Four-key operations carry an extra slot hash in calldata; see [§8](#8-cost-measurement-method) and [`docs/primitives.md`](primitives.md).
- **Status.** Included since `v0.1.0`.

### 6.6 Configuration commitment with hash openings

- **Mechanism and guarantees.** The account stores one 32-byte `STATE_SLOT` (counters, flags, and 192-bit `commitmentHigh`) plus a separate full 256-bit `PQ_ROOT_SLOT` and `PUBLISHED_SLOT`, rather than an on-chain array of keys ([Specification §5.3](spec/spec-part-02.md#53-configuration-commitment)). Ordinary classical spends read and write only `STATE_SLOT` and never touch post-quantum storage; every reserve-exposing operation checks the full 256-bit `PQ_ROOT_SLOT`.
- **Limits.** Derived binding strength is 160 bits before creation on a network and 192 bits for classical openings after creation, while the reserve anchor is always 256 bits. Classical public keys become public in calldata at creation and signing. After MIGRA with subsequent certificates, `commitmentHigh` is no longer maintained and current post-quantum state is read from `pqRoot()` and events ([Specification §5.4](spec/spec-part-02.md#54-state-word)).
- **Status.** Included since `v0.1.0`.

### 6.7 Proof of possession for every new key

- **Mechanism and guarantees.** glaux uses on-chain possession proofs for incoming keys. Every classical key and every post-quantum fingerprint signs an on-chain possession proof at creation; every incoming key in `REPLACE` or `ADD` signs the configuration digest; every new fingerprint in `INIT_RESERVE` or a post-quantum certificate signs its dedicated possession digest ([Specification §5.7](spec/spec-part-02.md#57-signature-domains)). An incoming key never counts as one of the two current signers authorizing its own entry. This blocks mistyped addresses and dead slots from entering the configuration.
- **Limits.** Possession proofs verify live signing capability at registration, not future secret availability or independence from correlated keys ([Specification §10.2](spec/spec-part-04.md#102-guarantees)).
- **Status.** Classical and post-quantum possession proofs are included in `v0.1.0`.

### 6.8 Key changes signed once and delivered to every network (lazy delivery)

- **Mechanism and guarantees.** glaux uses chain-agnostic configuration synchronization. Configuration changes omit `chainId` and expiry and are ordered strictly by `updateNonce` ([Specification §5.7](spec/spec-part-02.md#57-signature-domains)). One signed change applies on every current and future network; `SEL_UPDATE_SPEND` applies eligible undelivered changes (all except `OP_SET_MODULE`) in order inside the next spend on a lagging network, atomically. Any party holding the signed blocks can deliver them without being able to reorder them.
- **Limits.** Old keys remain valid on lagging networks until undelivered changes arrive there. Two conflicting changes signed for the same `updateNonce` fork networks. Lost public artifacts or pruned chain history can render future networks unreachable. Maximum 65,535 classical changes per network copy ([Specification §5.4](spec/spec-part-02.md#54-state-word)).
- **Status.** Included since `v0.1.0`.

### 6.9 Recovery from the chain, without a project server

- **Mechanism and guarantees.** glaux uses history-based state reconstruction. Two valid keys of the same group replace lost classical keys or authorize MIGRA and propagate the change across networks. A hybrid `initialize` emits `Configured` and one indexed `Discover(slotHash)` per classical slot (a native `n = 0` `initialize` emits `Configured` and `Migrated` only), changes emit `KeyChanged` and `PqChanged` (plus `Discover` for each incoming key of `REPLACE` and `ADD`), `publishConfig` emits a deduplicated snapshot per state without permission, and signed blocks remain in transaction calldata so any client can reconstruct state and replay history on lagging networks without app history or a project server ([Specification §7.9](spec/spec-part-03.md#79-recovery)).
- **Limits.** With a single key, nothing can be recovered; built-in recovery requires two keys of the same group ([keys left and what can be recovered](client-guidance.md#keys-left-and-what-can-be-recovered)). Recovery requires available on-chain history and cannot reconstruct unpublished off-chain authorizations; send `publishConfig` standalone ([client guidance](client-guidance.md#9-send-publishconfig-on-its-own)).
- **Client support.** Recovery uses published events and transaction calldata ([Specification §7.9](spec/spec-part-03.md#79-recovery)). The TypeScript client SDK `@glaux-eth/sdk` (`0.15.0`, [`sdk/`](../sdk/README.md), [docs/sdk.md](sdk.md)) was introduced in `v0.4.0` with recovery descriptors, chain reconstruction, and authenticated discovery, and the prototype in `scripts/recovery/` authenticates `Discover` candidates as described in [§5.3](#53-creation-spending-lazy-delivery-recovery-and-standard-interfaces); a full end-user wallet client remains [an open item](milestones.md#open-items-after-v010).

### 6.10 Post-quantum ready from day one: fingerprints in the address

- **Mechanism and guarantees.** glaux combines classical spending keys with a separately governed hash-based reserve committed into the address. Up to four `keccak256` fingerprints of FIPS 205 Pure SLH-DSA-SHA2-128s keys enter `pqRoot`, the configuration commitment, and the `CREATE2` address at creation, with an on-chain possession proof per non-zero fingerprint ([Specification §5.3](spec/spec-part-02.md#53-configuration-commitment)). Everyday spending incurs zero post-quantum verification overhead, and once two or more fingerprints exist, classical keys alone cannot modify or remove them.
- **Limits.** A hybrid account is not quantum-resistant before MIGRA: classical signatures authorize spending until MIGRA lands, and whoever breaks them first can spend. A native `n = 0` account has no such window. No proven quantum resistance is claimed. Hardware-backed post-quantum custody requires devices able to hold FIPS 205 SLH-DSA keys; fewer than two fingerprints grant no post-quantum authority; creation with fingerprints uses the native path only ([Specification §5.8](spec/spec-part-02.md#58-atomic-creation-with-full-proofs)).
- **Status.** Included since `v0.1.0`; formal post-quantum proofs sit in [`docs/milestones.md`](milestones.md#open-items-after-v010).

### 6.11 A post-quantum reserve with its own governance

- **Mechanism and guarantees.** As part of the same combination as Primitive 6.10, the four-position reserve vector has its own 32-bit `pqEpoch` and full 256-bit `PQ_ROOT_SLOT` anchor, independent of classical key slots. Below two fingerprints, two classical keys may only add fingerprints into empty slots with SLH-DSA possession proofs (`INIT_RESERVE`). From two fingerprints onward, only chain-agnostic certificates signed by two current post-quantum keys (plus possession proofs for every new fingerprint) can rotate the reserve, and no certificate may drop below two fingerprints ([Specification §6.2](spec/spec-part-02.md#62-reserve-vector-and-epoch)).
- **Limits.** With exactly two fingerprints, losing one loses post-quantum authority permanently. Below two fingerprints, two stolen classical keys can add their own fingerprints and seize or block the reserve. Replacing a device that holds the sole fingerprint requires adding at least two available fingerprints in one step before retiring it. Undelivered certificates exist only off chain; two certificates from the same root fork networks ([Specification §7.5](spec/spec-part-03.md#75-device-replacement)).
- **Status.** Included since `v0.1.0`.

### 6.12 MIGRA: a post-quantum migration the user decides

- **Mechanism and guarantees.** As part of the same combination as Primitive 6.10, two current post-quantum reserve keys sign a chain-agnostic MIGRA message (optionally carrying up to four undelivered certificates) that sets `MODE_PQ` irreversibly on each network where it is delivered, keeps the address unchanged, and refuses all classical operations thereafter ([Specification §6.4](spec/spec-part-02.md#64-migra)). MIGRA reads no external signal, needs no server, uses neither `ecrecover` nor `0x100`, is unaffected by concurrent classical key changes, and can be delivered by anyone on any network.
- **Limits.** MIGRA is a per-network race with no automatic alarm. Two MIGRA messages from the same `pqRoot` fork networks. Requires at least two available post-quantum keys; no proven quantum resistance is claimed ([Specification §6.4](spec/spec-part-02.md#64-migra)).
- **Status.** Included since `v0.1.0`.

### 6.13 After MIGRA: built-in post-quantum spending and an optional module

- **Mechanism and guarantees.** `SEL_PQ_SPEND` runs directly in `GlauxAccount` (calling `GlauxChecks` via `STATICCALL`, bypassing `GlauxCold`) with two SLH-DSA signatures bound to the current `pqRoot`, providing the built-in fallback while `UPGRADED` is clear. Two post-quantum keys may also install or rotate an optional post-quantum module (MIGRA or `SEL_PQ_MODULE` with monotonic `moduleEpoch`) to adopt a cheaper everyday post-quantum scheme once qualified; forwarding checks non-empty code, exact `extcodehash`, and the absence of the `0xef01` delegation prefix in `v0.15.0` at every call, plus post-delegation state-flag and core-slot transition checks ([Specification §5.10](spec/spec-part-02.md#510-dispatch-and-standard-interfaces)).
- **Limits.** An installed module executes via `DELEGATECALL` with full power over account storage outside the eight guarded slots. Built-in SLH-DSA spending is expensive relative to classical spending (see [§8](#8-cost-measurement-method) and [`docs/primitives.md`](primitives.md)). No everyday post-quantum module is qualified yet ([Specification §6.5](spec/spec-part-02.md#65-spending-after-migra)).
- **Status.** Built-in post-quantum spend and module routing are included in `v0.1.0`; future everyday post-quantum schemes are post-release roadmap work ([`docs/milestones.md`](milestones.md#open-items-after-v010)).

### 6.14 Votes bound to their slot

- **Mechanism and guarantees.** Every classical quorum operation binds each voter's signature to its authenticated pre-state slot index and slot hash—via `GlauxVote(operationDigest, voterIndex, voterSlotHash)` for key types `1`–`3` and via the family's readable EIP-712 `*Vote` struct (`GlauxConfigVote`, `GlauxModuleConfigVote`, `GlauxReserveConfigVote`, `GlauxSpendVote`, `GlauxUserOpVote`, or `GlauxMessageVote`) carrying `voterIndex` and `voterSlotHash` for `SECP256K1_EIP712` (`kind = 4`)—separating the signed messages of the two slots and separating current votes from candidate registration proofs ([Specification §5.2](spec/spec-part-02.md#52-key-types)).
- **Limits.** Per-slot vote binding is a structural safeguard, not a complete proof of vote independence for correlated keys or keys supplied by third parties; residual quorum assurance remains an open requirement before external audit ([Specification §3](spec/spec-part-01.md#3-assumptions)).
- **Status.** Included since `v0.1.0`; residual quorum assurance for correlated or third-party keys sits in [`docs/milestones.md`](milestones.md#open-items-after-v010).

### 6.15 Signed batches with a per-call gas minimum

- **Mechanism and guarantees.** Native and post-quantum spends execute ordered batches of up to 255 plain `CALL`s (never `DELEGATECALL`), atomically, under a reentrancy `LOCK` ([Specification §5.6](spec/spec-part-02.md#56-compact-calldata-format)). Each call carries a signed `minCallGas` that the account enforces before calling, preventing a submitter from starving an inner call while letting the outer batch succeed.
- **Limits.** Enforcing `minCallGas` protects the gas budget delivered to the callee, not the application outcome (a call to an empty address or a callee that catches internal failures can still return success). The fixed overhead bound must be qualified per network and fork; a submitter can delay execution until `validUntil` ([Specification §7.1](spec/spec-part-03.md#71-native-spending)).
- **Status.** Included since `v0.1.0`; per-network and per-fork qualification of the overhead bound is required before qualifying any network.

### 6.16 ERC-4337 support

- **Mechanism and guarantees.** glaux implements ERC-4337 through EntryPoint v0.7 (constant address) with the same two-key quorum, non-reverting validation via caught self-call, an attempted top-up to EntryPoint from the anchored account's native balance only when there is no paymaster and EntryPoint requests a nonzero amount, and execution-time checks on `expectedConfig` and `expectedUpdateNonce` so in-bundle key rotations invalidate later user operations validated on old keys ([Specification §7.2](spec/spec-part-03.md#72-erc-4337-spending)). Native execution never depends on ERC-4337.
- **Limits.** Creation with post-quantum fingerprints is inadmissible under ERC-7562 mempool rules and uses the native path only. Creation without fingerprints can be griefed once per network (the user re-signs one ordinary user operation; authority does not change). `GlauxEntry` omits `senderCreator` enforcement (declared factory deviation). Source reading of five open-source bundlers showed four refuse P-256 precompile calls during validation under default settings. The 2026-12-14 read-only Sepolia bundler simulations returned gas estimates only ([PQ/AA matrix](pq-aa-matrix.md)); funded submission, mempool admission, and inclusion remain open, so runtime bundler acceptance is unverified, and creation through ERC-4337 with software P-256 verification needs a high verification gas limit that some bundlers may refuse ([Specification §5.8](spec/spec-part-02.md#58-atomic-creation-with-full-proofs)).
- **Status.** Included since `v0.1.0`; per-network runtime bundler acceptance and software P-256 verification gas measurement sit in [`docs/milestones.md`](milestones.md#open-items-after-v010).

### 6.17 Message signatures and sign-in (ERC-1271, ERC-6492)

- **Mechanism and guarantees.** glaux implements ERC-1271: `isValidSignature` verifies two slot-bound classical signatures over a digest binding `chainId`, account, message hash, and non-zero `validUntil`, returning the ERC-1271 magic value via a non-reverting self-call check. For accounts not yet created on a network, the design is intended to be compatible with ERC-6492 verifiers by simulating full account creation through `GlauxEntry`. From native birth or after MIGRA, the base core skips classical verification and `isValidSignature` answers only through an admissible post-quantum module, otherwise returning `0xffffffff` ([Specification §6.5](spec/spec-part-02.md#65-spending-after-migra)).
- **Limits.** Signed messages leave no on-chain nonce trace ([Specification §7.3](spec/spec-part-03.md#73-message-signatures)). ERC-6492 counterfactual, key-rotation, and post-MIGRA flows are verified locally in `test/entry/GlauxErc6492E2E.t.sol`; external third-party ERC-6492 verifiers on public networks remain unverified.
- **Status.** ERC-1271 is included since `v0.1.0`; local end-to-end ERC-6492 tests are included since `v0.3.0`, while third-party public-network verifier tests sit in [`docs/milestones.md`](milestones.md#open-items-after-v010).

### 6.18 Receiving is always possible

- **Mechanism and guarantees.** The 52-byte clone returns immediately on empty calldata so 2,300-gas `transfer()`/`send()` payments succeed; ERC-721, ERC-1155, and pure ERC-777 receive hooks write nothing and ignore `LOCK`; no Glaux contract registers the account in ERC-1820 on its own paths; non-empty unknown calldata follows module dispatch at every call value ([Specification §5.9](spec/spec-part-02.md#59-receiving-assets)).
- **Limits.** Funds sent before creation can become inaccessible if creation proofs can no longer be produced. Funds sent by mistake to `GlauxAccount`'s implementation address cannot be used by any account ([Specification §10.4](spec/spec-part-04.md#104-limits-and-qualification-gates)).
- **Status.** Included since `v0.1.0`.

### 6.19 An immutable core with no administrator

- **Mechanism and guarantees.** None of `GlauxAccount`, `GlauxCold`, `GlauxChecks`, `GlauxEntry`, `P256SoftVerifier`, or `GlauxSlhVerifier` has an owner, administrator, or global pause switch. Bytecode is reproducible offline from source and guarded by a CI code-hash lock; the ABI surface is closed at 13 public functions, 11 compact selectors, 8 custom errors, 8 events, and one exact-consumption binary grammar ([Specification §5.1](spec/spec-part-02.md#51-components-and-addresses)).
- **Limits.** Immutability means defects cannot be patched unilaterally by maintainers—fixes require either the specified account-authorized code-update channel or migrating to a new account. The account trusts each network's `0x100` P-256 precompile ([Specification §10.1](spec/spec-part-04.md#101-assets-and-adversaries)).
- **Status.** Included since `v0.1.0`; external audit sits in [`docs/milestones.md`](milestones.md#open-items-after-v010).

### 6.20 P-256 on any EVM network: precompile first, software fallback

- **Mechanism and guarantees.** P-256 and WebAuthn signatures call `0x100` first (following EIP-7951), accepting success only on an exact 32-byte return word equal to `1`. Otherwise, the contract probes `0x100` with a known valid vector and, only if `0x100` accepts it, with the same vector after flipping the lowest digest bit. `0x100` is treated as present only if it accepts the first probe and refuses the second; in every other case the deterministically deployed MIT-licensed `P256SoftVerifier` decides. Every core constructor pins that verifier by `P256_SOFT_HASH` ([Specification §5.1](spec/spec-part-02.md#51-components-and-addresses)).
- **Limits.** The probe decides only whether a rejection by `0x100` is final: a network with a broken `0x100` precompile that erroneously returns `1` on the first call would still accept forged P-256 signatures. Where `0x100` is absent, software verification is substantially more expensive (see [§8](#8-cost-measurement-method) and [`docs/primitives.md`](primitives.md)). Runtime bundler acceptance of `0x100` in validation is unverified, and ERC-4337 creation with software P-256 verification needs a high verification gas limit that some bundlers may refuse ([Specification §7.2](spec/spec-part-03.md#72-erc-4337-spending)).
- **Status.** Included since `v0.1.0`; per-network software-path qualification sits in [`docs/milestones.md`](milestones.md#open-items-after-v010).

### 6.21 Core upgrade channel

- **Mechanism and guarantees.** Two distinct current SLH-DSA reserve keys authorize each core replacement at the same account address. The signed digest binds the destination, exact runtime hash, increasing epoch, expiry, full PQ root, and account. The destination must return the expected layout sentinel. [Specification §8](spec/spec-part-03.md#8-code-upgrades)
- **Limits.** A replacement module executes via `DELEGATECALL` with the account’s storage authority, subject to the frame return guard. [Specification §5.10](spec/spec-part-02.md#module-frame-return-guard)
- **Status.** The frozen `v0.6.0` core implements the channel. `GlauxCoreReplacementV2` shipped as an opt-in upgrade target in `v0.11.0`. Replacement core qualification remains open.

### 6.22 Client safeguards

- **Mechanism and guarantees.** glaux uses established client-safety practices: normative wallet-side guidance closing hazards no contract can observe—journaling before signing to prevent equivocation, revealing the receiving address only after collecting all creation proofs, warning before wiping a device or adding a single fingerprint beside a lost sole fingerprint, delivering history in order, backing up creation and certificate artifacts off the signing device, verifying state from an independent RPC view, showing receiving only on qualified networks, sending `publishConfig` standalone, and signing explicit per-call gas budgets ([Specification §10.5](spec/spec-part-04.md#105-client-and-contract-obligations)).
- **Limits.** Client safeguards protect users only when the wallet implements them; no contract guarantee depends on any client, and the TypeScript client SDK `@glaux-eth/sdk` ([docs/sdk.md](sdk.md)) still needs its own audit. The initial npm package `@glaux-eth/sdk` `0.1.0-alpha.0` shipped with repository release `v0.4.0`. Version `0.12.0` shipped on npm (`latest` and `alpha` dist-tags, `npm install @glaux-eth/sdk`; publication of `0.15.0` to npm remains pending) ([Specification §1.1](spec/spec-part-01.md#11-intent)).
- **Status.** Specified in [`docs/client-guidance.md`](client-guidance.md); `@glaux-eth/sdk` `0.15.0`, buildable from the repository checkout while npm currently serves `0.12.0` under the `latest` and `alpha` dist-tags ([`sdk/README.md`](../sdk/README.md), [`docs/sdk.md`](sdk.md)), implements write-before-sign journaling, per-call gas budgets, and strict decoders, while a full end-user wallet client remains open in [`docs/milestones.md`](milestones.md#open-items-after-v010).

---

## 7. Positioning

See the [wallet comparison](comparison.md) for account-by-account evidence, costs, and sources. The [verification matrix](evidence.md#verification-matrix) tracks the experiments still needed.

### What a holder gives up

- **Recovery assistance.** No provider can reset a glaux account for its holder. Recovery requires two usable keys of the same group. A holder who wants assisted recovery should compare the credentials and services the recovery procedure requires ([Specification §1.3](spec/spec-part-01.md#13-non-goals)). See the [wallet comparison](comparison.md).
- **Device support and assurance.** Audit and deployment status are tracked in the [README](../README.md#status). Two Safari passkey rows (MacBook Pro and iPhone 15 Pro) are `founder-verified` for WebAuthn only; the other six matrix rows (other browsers, FIDO2 keys, hardware wallets, and RP ID survival) remain `untested` ([device testing](device-testing.md#hardware-qualification-matrix)). See [open items after v0.1.0](milestones.md#open-items-after-v010) and [evidence](evidence.md).
- **Standards breadth and bundler acceptance.** glaux rejects EIP-7702 as a root authority and provides opt-in ERC-7579 modularity via `Glaux7579Adapter` (OFF by default; compatibility with specific third-party ERC-7579 modules remains unverified); ERC-6492 is verified locally in `test/entry/GlauxErc6492E2E.t.sol` but unverified against external public-network verifiers; runtime ERC-4337 bundler acceptance of P-256 validation through `0x100` remains unverified on live public networks (source reading of five open-source bundlers found four refuse it under default settings, and `scripts/bundler/probe_bundler.py` provides a live probe); and ERC-4337 creation with software P-256 verification needs a high verification gas limit that some bundlers may refuse.
- **Cost trade-offs.** Longer glaux signatures increase L1 data fees on data-fee rollups compared with compact ECDSA multisigs; networks without the `0x100` P-256 precompile pay substantially more for software P-256 verification; post-quantum operations (creation with fingerprints, certificates, MIGRA, and built-in post-quantum spends) are substantially more expensive than classical operations, and creation with fingerprints cannot use ERC-4337 ([Specification §5.8](spec/spec-part-02.md#58-atomic-creation-with-full-proofs)). See [§8](#8-cost-measurement-method) and [`docs/comparison.md`](comparison.md).
- **Lazy delivery, equivocation, and submitters.** On any lagging network, replaced keys remain valid until undelivered changes arrive; two conflicting signed changes for the same counter or root fork networks; and someone must send each transaction on the target network, although the account itself can bear the gas cost in that network's native currency through the ERC-4337 EntryPoint (unless a paymaster pays) or via a refund call in a native batch, with no cross-network gas payment ([Specification §7.1](spec/spec-part-03.md#71-native-spending)).
- **Open assurance items.** Vote independence for correlated or third-party-supplied keys and formal post-quantum proofs remain open work ([Specification §3](spec/spec-part-01.md#3-assumptions)).

---

## 8. Cost measurement method

For each operation, compare complete transactions on the same network and release build. The ordinary single-key EOA is the personal wallet baseline. The [cost comparison](comparison.md#cost-comparison) defines matched multisig operations, signer configurations, software P-256 measurements, and network fee components ([Specification §4.1](spec/spec-part-01.md#41-measurement-method)).

---

## 9. Roadmap and post-v0.1.0 work

For the scope of each release phase, see [what v0.1.0 delivers](milestones.md#what-v010-delivers). Before choosing a network or relying on a client feature, check [open items after v0.1.0](milestones.md#open-items-after-v010). The roadmap lists [candidate studies](milestones.md#candidate-items-under-study) separately.

### Repository, build, contributions, and licence

The public repository is [`github.com/glaux-eth/glaux`](https://github.com/glaux-eth/glaux) (first release tag `v0.1.0`, CI workflow `.github/workflows/ci.yml` with badge `ci`). Build and test commands are documented in `.github/workflows/ci.yml` and `CONTRIBUTING.md`; the build pins Foundry 1.7.1, `solc` 0.8.28 (account contracts), `solc` 0.8.21 (`P256SoftVerifier`), and Python 3.12. Contributions are welcome through issues and pull requests; pull requests are reviewed and merged by the repository owner.

glaux contract source files are licensed under the **MIT** licence ([Specification §1.2](spec/spec-part-01.md#12-requirements)). Vendored dependencies are `forge-std` (MIT or Apache-2.0, tests), `p256-verifier` (MIT, source of `P256SoftVerifier`), and `openzeppelin-contracts` v5.0.2 (MIT, used only through `account-abstraction` in tests). `account-abstraction` v0.7.0 is not vendored: the release checkout omits it, and CI fetches it at a pinned commit and verifies its Git tree for tests only (GPL-3.0 at package root; test-used files carry GPL-3.0, GPL-3.0-only, and LGPL-3.0-only identifiers). Contract sources import only other contract sources ([`lib/VENDORED.md`](../lib/VENDORED.md)). Two test-only exceptions exist: the NIST ACVP test vectors (used to test `GlauxSlhVerifier`) and the Unlicense file in the `account-abstraction` dependency. See [`docs/licences.md`](licences.md) for the full licence inventory and patent notice.
