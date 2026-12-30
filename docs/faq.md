# Frequently asked questions

Short answers to the questions people ask when learning how glaux works. Follow the link at the end of each answer or read the [overview](overview.md), [concepts](concepts.md), and [glossary](glossary.md) for full detail.

## Purpose and ownership

### What is glaux? Is it a wallet app?

No: glaux is an open EVM smart account protocol for personal self-custody, not a single wallet app. Any compatible mobile wallet, desktop wallet, or command-line recovery tool can operate the same account address ([Specification §1.1](spec/spec-part-01.md#11-intent)).

### Why does glaux exist if hardware wallets already exist?

A single hardware wallet protects a key, but losing it stops access until a seed phrase is restored and it does not pair everyday signing with an independent recovery quorum. glaux lets a holder combine everyday devices with an independent exit quorum, or use hardware signers across every slot ([keys and signatures](keys-and-signatures.md#key-types-and-device-classes)).

### What does independent ownership mean here—and what does it not promise?

No original wallet vendor or recovery service must approve recovery when the holder keeps a usable quorum, the account address or `BirthSegment`, public signed history, an eligible network, and native gas. The protocol removes privileged intermediaries; it does not remove dependence on authenticators, RPC endpoints, blockchains, or gas ([Specification §10.4](spec/spec-part-04.md#104-limits-and-qualification-gates)).

## Security

### Is there a seed phrase?

No. glaux uses individual keys with no seed phrase, root key, or deployer key: any two of three or four classical keys act in classical mode, while native `n = 0` accounts use two SLH-DSA keys from birth ([concepts](concepts.md#key-slots-and-threshold)).

### How should I choose my three or four keys?

Place keys on separate devices and separate sync accounts so one lost or unlocked device cannot trigger two signers. Two-of-three or two-of-four protection against single-point compromise holds only when two keys are not usable from the same place ([client guidance](client-guidance.md#13-require-minimum-signer-diversity-before-funding)).

### Does a cloud provider control my account if I use a synchronized passkey?

No, a synchronized passkey holds only one classical slot and cannot act alone. Check the passkey manager's encryption, recovery, and signing policies, and pair an independent `C+D` exit quorum so recovery does not depend on that provider ([client guidance](client-guidance.md#optional-independent-exit-profile-and-recovery-descriptor)).

### If my phone can trigger two keys, are they two independent security domains—and will I see one prompt or two?

No: two distinct keys usable from one unlocked phone or one sync account form a single compromise domain (`two distinct keys` does not imply `two security domains`). Prompt counts depend on the operating system and wallet and remain unverified on real devices ([evidence](evidence.md)).

### Can one key move funds or change keys?

No. Moving funds or changing classical keys always requires valid signatures from two distinct slots, with separate per-slot digests, duplicate-key rejection, and no waiting periods. Two stolen classical keys can spend and rotate classical keys before `MIGRA`, though once two or more post-quantum fingerprints exist they cannot alter the reserve ([threat model](threat-model.md#guarantees-and-trust-boundaries)).

### Do I need a server, a specific app, or a bundler?

No. glaux contracts have no server, administrator, owner, or global switch, and any submitter can send transactions on the native path. ERC-4337 (fixed EntryPoint v0.7) is optional for classical spends; creation with post-quantum fingerprints uses the native path only, and live bundler admission and inclusion for P-256 verification remain open ([PQ/AA matrix](pq-aa-matrix.md), [concepts](concepts.md#submitter)).

### Can a submitter tamper with my transaction or starve an inner call of gas?

No. A relayer, bundler, or paymaster cannot forge signatures, alter calls in a signed batch, or reorder configuration changes (`updateNonce` enforces strict order). Native batches run plain `CALL`s only—never `DELEGATECALL`—under a reentrancy lock, revert atomically on failure, and enforce a signed minimum call gas budget; a submitter can only censor or delay within the signed expiry ([concepts](concepts.md#native-spending-batches)).

### Can a malicious app move my funds if I approve what it asks for with both keys?

Yes. Before `MIGRA`, two valid classical signatures authorize whatever calls sit inside the signed batch, with no core spending limits or target allowlists. `SECP256K1_EIP712` signers display named struct fields (such as `GlauxSpendVote`), though batch calls still appear as `callsHash`, so the wallet client must decode and explain every call ([threat model](threat-model.md#guarantees-and-trust-boundaries)).

### What exactly does a hardware wallet sign for a `SECP256K1_EIP712` key?

A `kind = 4` key signs one flat, readable EIP-712 struct directly—`GlauxBirth`, `GlauxConfig`, `GlauxConfigVote`, `GlauxModuleConfigVote`, `GlauxReserveConfigVote`, `GlauxSpendVote`, `GlauxUserOpVote`, or `GlauxMessageVote`—under the chain-agnostic domain `name = "Glaux"`, `version = "1"`, `verifyingContract` = account address, with no blind `GlauxAuthorize` wrapper. Hash-valued fields (`callsHash`, `subject`, `userOpHash`, `hash`) still require client decoding ([keys and signatures](keys-and-signatures.md#secp256k1-raw-secp256k1_raw-and-readable-eip-712-secp256k1_eip712)).

### Do key changes revoke existing ERC-20 token approvals or signed ERC-1271 messages?

No for external ERC-20 token approvals, which live on token contracts and must be revoked explicitly with an account transaction. Signed ERC-1271 messages leave no on-chain nonce trace and remain valid before expiry and `MIGRA` whenever both signed slots hold their signed indices and typed key hashes ([Specification §7.3](spec/spec-part-03.md#73-message-signatures)).

### Can I sign in to applications with my glaux account without paying gas?

Yes. Before `MIGRA`, glaux verifies two-key classical ERC-1271 signatures via a free `eth_call`. The signatures bind `chainId`, the account, the message hash, and a non-zero expiry. After `MIGRA`, `isValidSignature` uses an admissible post-quantum module or returns `0xffffffff`. Uninitialized accounts without post-quantum fingerprints can use ERC-6492 creation simulation through `GlauxEntry`. Local tests and read-only probes of the live `v0.6.0` (k1) deployment on four Sepolia testnets verified this path. Third-party ERC-6492 verifiers remain untested. [Concepts](concepts.md#erc-1271-and-erc-6492-gas-free-sign-in) · [Probe results](proofs/issue-47/live-v060-matrix.md#erc-6492-universal-verifier)

### Can I use my account to prove that it approved a document without publishing the document?

Yes. Sign an ERC-1271 message that states the approval and commits to the document hash; any verifier can check it via `eth_call` to `isValidSignature` (or ERC-6492 simulation before initialization) without publishing the document or leaving an on-chain receipt. A valid result proves only key-quorum approval under the configuration at the checked block—not identity, legal status, or signing time ([concepts](concepts.md#erc-1271-and-erc-6492-gas-free-sign-in), [threat model](threat-model.md#declared-limits)).

## Keys and recovery

### Which devices and wallets work with glaux—can I use three wallets or only FIDO2 security keys?

Any combination of four classical key types works, including all three or four slots of one type: raw P-256, WebAuthn P-256 (passkeys and FIDO2 security keys with UP and UV), raw secp256k1, and readable EIP-712 secp256k1. Specific commercial hardware models and passkey managers remain unverified on real devices, and no specification path adds another classical key type to an existing account ([keys and signatures](keys-and-signatures.md#key-types-and-device-classes)).

### Can I use an NFC tag or card as one of my signing keys?

An NFC smartcard or security key works if the wallet client can obtain signatures in one of the four supported classical formats; a data-only NFC tag cannot sign. Compatibility with specific commercial devices remains unverified ([keys and signatures](keys-and-signatures.md#key-types-and-device-classes)).

### What happens if I lose one key, and how many signatures does replacing a phone require?

The remaining classical keys replace the lost key immediately with no old device and no waiting period. The contract verifies three signatures—two votes from current keys plus a possession proof from the incoming key—signed once and delivered in `updateNonce` order on each network (standalone via `config` or bundled via `updateAndSpend`); real-device prompt counts remain unverified ([multichain](multichain.md#ordered-lazy-delivery-of-classical-changes)).

### What happens if I lose two keys?

Recovery depends on whether at least two keys remain usable within the same group—classical keys before `MIGRA`, or post-quantum reserve keys via `MIGRA`/`pqSpend`—because one key alone recovers nothing and a classical key cannot combine with a reserve key. A four-key classical account still has two classical keys left to `REPLACE` both lost slots, a three-key account must fall back to two reserve keys via `MIGRA`, and a native `n = 0` account needs two remaining reserve keys ([recovery walkthrough](recovery-walkthrough.md#native-post-quantum-accounts-n--0)).

For every remaining-key combination and its recovery path, see the canonical table in [Keys left and what can be recovered](client-guidance.md#keys-left-and-what-can-be-recovered).

### If an unlocked phone can use two of my keys, can my two backup keys still recover the account?

Yes on a four-key account if both backup keys are still current before the exposed pair replaces them, or via `MIGRA` if you still hold two current post-quantum reserve keys. While both classical pairs remain current, either pair can spend or rotate locally and a conflicting change accepted first invalidates the other pair's planned update—which is why keys belong on separate devices and sync accounts ([client guidance](client-guidance.md#keys-left-and-what-can-be-recovered)).

### Can I replace my signing devices later without changing my address?

Yes. Two current classical keys plus an incoming possession proof authorize `REPLACE` on any classical slot, and a fourth key can be registered at birth or added/removed later, keeping the same `CREATE2` address across eligible networks ([Specification §7.4](spec/spec-part-03.md#74-key-replacement-and-deferred-delivery)).

### Why is there an optional fourth key?

A fourth classical key lets an account survive losing two keys at once—for example, a phone and a synchronized passkey tied to one cloud account—while keeping an independent `C+D` pair away from everyday devices. Four keys can be registered at creation or the fourth slot can be added later with two current votes plus an incoming possession proof (and removed later with two votes); every classical seat holds equal authority ([concepts](concepts.md#the-optional-fourth-key)).

### Can I recover after losing my phone and cloud account together?

Yes on a four-key account with an independent `C+D` pair kept outside the phone and cloud account, provided the account address or `BirthSegment`, signed history, and an eligible network are available. On a three-key account, only one classical key remains, so recovery requires two usable keys in a post-quantum reserve of at least two fingerprints via `MIGRA` ([recovery walkthrough](recovery-walkthrough.md)).

### How do I recover my account if my wallet app or its services disappear?

Give any compatible client two usable keys in the active group plus the account address or `BirthSegment`; it rebuilds published state from on-chain events, transaction calldata, `pqRoot()`, and permissionless `publishConfig`, needing only network gas. Store public artifacts (address, `BirthSegment`, signed updates, and undelivered certificates) outside signing devices, because pruned RPC history or unpublished authorizations cannot be reconstructed from chain data alone without the address and creation data ([multichain](multichain.md#recovery-from-chain-data)).

### Do I really need only two keys, and can two signing devices alone find an unknown account address?

Two keys provide signing authority, not missing history. Hybrid accounts emit `Discover(bytes32 indexed slotHash)` on creation and on classical `REPLACE`/`ADD` so a holder of one current classical key can query `eth_getLogs` without a full-chain `topic0` scan, while native `n = 0` and `MODE_PQ` accounts emit no `Discover` and still require the retained address or `BirthSegment`. Upgraded copies require the same locator because key-based discovery rejects them.

Because any contract or installed `DELEGATECALL` module can forge `Discover` logs, clients must verify every candidate's clone bytecode, state word (`ANCHORED` set and both `MODE_PQ` and `UPGRADED` clear), and signed transaction calldata before trusting or displaying it; see the exact three-step check in [verify `Discover` candidates](client-guidance.md#12-verify-discover-candidates-before-trusting-them).

### Can I recover using two YubiKeys if the original app and website domain disappear?

That is not yet a qualified guarantee. Although the contract ignores `rpIdHash` and `signCount` ([Specification §5.2](spec/spec-part-02.md#52-key-types)), browsers and operating systems bind standard WebAuthn credentials to a relying-party domain, so direct CTAP recovery on roaming FIDO2 keys must be qualified per authenticator model ([evidence](evidence.md)).

### Do I have to use lazy delivery?

No. Delivery timing is a client choice: send `config` immediately for one classical change, or bundle 1–255 ordered changes with a spend via `updateAndSpend`. Immediate delivery is recommended on funded networks after any lost or suspected compromised key ([client guidance](client-guidance.md#ordered-delivery-and-transport-reconstruction)).

### What if an RPC provider or bundler disappears?

Switch RPC endpoints or submit transactions directly through another EOA or relayer on the native path, with no bundler or project server required. Working endpoints and network gas remain necessary ([evidence](evidence.md)).

### Do I need a particular wallet app? Where does the name come from?

No—any client implementing the specification can operate and recover the account. The name *glaux* (γλαύξ) refers to the little owl on the Athenian silver tetradrachm.

## Gas and fees

### Who pays gas, and can the account pay for itself?

A submitter—a relayer, bundler, or another user account—must send the outer transaction, and the account can pay for it from its own native balance on that network. On ERC-4337, EntryPoint uses the account or paymaster deposit (and an anchored account covers a nonzero shortfall when no paymaster is used); on the native path, a call inside the signed batch can refund the submitter ([concepts](concepts.md#submitter)).

### How do creation and payment fees compare with an ordinary single-key wallet?

No published release comparison figure exists yet. The [cost comparison](comparison.md#cost-comparison) compares matched operations, signer configurations, and networks including execution and data fees.

### Token swaps normally take two transactions (approve and swap)—can glaux do them in one?

Yes. Two keys authorize one ordered batch containing both the approval and the swap; if either call reverts, the whole batch reverts ([concepts](concepts.md#native-spending-batches)).

### Can my wallet show me one confirmation for a token approval and swap?

One signed batch covers both calls, but the number of prompts depends on the wallet and signing devices and remains unverified on real devices. A `SECP256K1_EIP712` key signs readable `GlauxSpendVote` fields while batch calls appear only as `callsHash`, so the client must decode and show both calls ([concepts](concepts.md#native-spending-batches)).

### Is replacing a key free?

Signing a replacement costs no gas; applying it costs gas on each network that receives it, either standalone (`config`) or bundled with a spend (`updateAndSpend`) ([multichain](multichain.md#ordered-lazy-delivery-of-classical-changes)).

### Can I recover funds on a network where I hold tokens but have no native currency?

Yes, if you have the required signing quorum and someone fronts native gas on that network. A relayer or helper EOA can submit on the native path and be reimbursed by a token transfer inside the signed batch, or an ERC-4337 paymaster can sponsor classical spends (creation with post-quantum fingerprints uses the native `GlauxEntry` path) ([concepts](concepts.md#erc-4337-bundlers-and-paymasters)).

### Why must gas and fees be measured separately on every network?

Networks have different execution gas schedules, L1 data fees, operator fees, and P-256 precompile availability (software fallback costs more) ([comparison](comparison.md#measurement-method)).

### If the account code is updated multiple times through the core upgrade channel, does each update add another forwarding hop and increase gas?

No. Each upgrade replaces the target in the same slot at the same address, so an upgraded account has at most one extra forwarding hop regardless of how many upgrades occur. That single hop adds roughly `6,800` dispatch gas plus guard costs, and every replacement core must be measured before qualification ([Specification §8.7](spec/spec-part-03.md#87-upgrade-cost-interpretation)).

### What happens on an untouched network after many key rotations?

Signed transitions replay in strict `updateNonce` order without retired private keys, up to `255` classical blocks per `updateAndSpend` transaction (larger backlogs split across multiple transactions). Local Foundry curves for `1`–`255` rotations are published in [replay cost curve](replay-cost-curve.md); birth cost on untouched copies and live rollup data fees remain open ([evidence](evidence.md)).

## Networks and addresses

### How can my account receive funds before it has been created on chain?

Its `CREATE2` address is deterministic from its initial configuration commitment and zero salt, and any EVM address can hold ETH and tokens before code exists there. The first outgoing transaction deploys the 52-byte clone, initializes it with the creation proofs, and executes atomically; never deposit before saving the complete `BirthSegment` ([multichain](multichain.md#receiving-before-creation-and-reusing-creation-data)).

### How do I know my address before creation—do all my keys have to sign first just to see it?

The address can be computed before signing from the initial keys and reserve fingerprints (plus module triple for native birth), with zero salt. As a safeguard, wallets should not display the address for deposits until every initial key and non-zero reserve fingerprint has produced its off-chain creation proof and the `BirthSegment` is saved outside the signing devices ([client guidance](client-guidance.md#2-collect-all-creation-proofs-before-showing-the-address)).

### Does glaux have the same address on every EVM network, and which networks are supported?

Yes: the shared contracts are chain-ID independent and deploy deterministically, so the same initial configuration yields the same `CREATE2` address on every eligible EVM network regardless of who pays for creation. Target networks are Ethereum, Base, and Arbitrum, though no network is qualified or canonically deployed yet; distinct `chainId` values provide replay isolation ([multichain](multichain.md#network-qualification-and-exclusions)).

### Why does each network need to be qualified separately, and what does qualification check?

EVM networks differ in precompiles, gas schedules, and fee models even when bytecode is identical. Qualification verifies the deterministic deployment proxy and matching code hashes for all six shared contracts, Prague compatibility and call-guard overhead, P-256 `0x100` precompile conformance (or software-verifier qualification), full fee and end-to-end tests, and `chainId` isolation plus ERC-4337 bundler acceptance where used ([multichain](multichain.md#requirements-to-qualify-a-network)).

### What should a DeFi or perpetuals app support before I can use my glaux account with it?

It must run on a qualified network with the canonical contracts and accept calls from a contract wallet. Flows requiring off-chain logins or signed orders must support ERC-1271 (and ERC-6492 for uninitialized accounts); after `MIGRA`, classical ERC-1271 stops unless an admissible post-quantum module is installed ([concepts](concepts.md#erc-1271-and-erc-6492-gas-free-sign-in)).

### What happens on lagging networks after a key change?

Previous keys remain valid on a lagging network until the signed update arrives there in `updateNonce` order, because glaux has no L1 registry and no remote freeze. One old key still cannot spend, but two compromised old keys could act or conflict; journal before signing to prevent equivocation ([multichain](multichain.md#lagging-networks-and-their-risks)).

### Do I need my old phone to use a network I have not visited through several key changes?

No, provided you have the complete `BirthSegment` (if uninitialized there) and the compatible signed update history (`REPLACE`, `ADD`, `REMOVE`, and any reserve updates) up to the current quorum. Deliver them in `updateNonce` order without re-signing; lost unpublished authorizations cannot be reconstructed from chain data alone without the address and creation data ([multichain](multichain.md#ordered-lazy-delivery-of-classical-changes)).

### If my funds are deposited in a DeFi protocol, can I still manage the position after replacing a key?

Yes, if the protocol tracks positions by your glaux address and accepts contract-wallet calls. Because the address never changes through `REPLACE` or `MIGRA`, the new quorum controls the position as soon as the update lands on that network ([multichain](multichain.md#ordered-lazy-delivery-of-classical-changes)).

## Post-quantum and MIGRA

### Is glaux quantum-resistant, or does anything guarantee proven quantum security today?

Native `n = 0` accounts are **PQ-only from block 0**, while hybrid accounts with a usable SLH-DSA reserve are **PQ-ready** and remain exposed to a classical curve break on each network until `MIGRA` runs there. Formal QROM analysis and an external audit remain open ([post-quantum design](post-quantum.md)).

### Who triggers MIGRA, how does it work, and why is there no automatic "quantum canary"?

Only the account holder triggers `MIGRA`, by signing one chain-agnostic message with two distinct keys from the current post-quantum reserve; there is no server, administrator, or automatic canary. Anyone can relay that signed `MIGRA` message to every network without using `ecrecover` or P-256, permanently disabling classical authority and leaving built-in two-key SLH-DSA spending immediately usable ([post-quantum design](post-quantum.md#migra-who-when-and-what-changes)).

### Why does glaux use SLH-DSA-SHA2-128s instead of ML-DSA or draft schemes such as SLH-DSA-SHA2-128-24?

Pure SLH-DSA-SHA2-128s (FIPS 205 final, empty context over the 32-byte digest) is a finalized hash-based standard with NIST ACVP test vectors and an on-chain verifier using only the SHA-256 precompile. Draft schemes (SLH-DSA-SHA2-128-24) and ML-DSA fingerprints are excluded from the reserve, and because SLH-DSA signatures are 7,856 bytes each (15,778 bytes per pair), creation with fingerprints uses native `GlauxEntry` rather than ERC-7562 [1] mempool submission ([post-quantum design](post-quantum.md#signature-scheme-and-fixed-format)).

### Can glaux adopt cheaper everyday post-quantum schemes—such as ML-DSA or STARK aggregation—later?

Yes, via the optional delegated module slot—set at native `n = 0` birth, during `MIGRA`, via `SEL_PQ_MODULE`, or before `MIGRA` via `OP_SET_MODULE`—without changing the address or disabling the built-in SLH-DSA fallback. The separate [`glaux-eth/pq-stark-prover`](https://github.com/glaux-eth/pq-stark-prover) repo demonstrated recursive verification of 128 SLH-DSA signatures on Ethereum Mainnet, while the local experimental verifier (`Poseidon2DeepFriBatchVerifier`) checks a non-zero-knowledge [Poseidon2 preimage proof](poseidon2-deep-fri.md) and cannot authenticate SLH-DSA signatures; qualified daily proof systems and ML-DSA integration remain open ([post-quantum design](post-quantum.md#optional-post-quantum-module)).

### How many post-quantum fingerprints should I register, and what if my hardware cannot hold SLH-DSA keys?

Register at least two fingerprints (`m >= 2`) for immediate post-quantum authority and three or four (`m >= 3`) to tolerate losing one or two post-quantum keys; losing one of two destroys post-quantum authority permanently. Accounts with zero or one fingerprint are accepted when hardware cannot hold SLH-DSA keys, but carry no post-quantum authority and leave empty reserve slots writable by two classical keys via `INIT_RESERVE` until `m >= 2` ([post-quantum design](post-quantum.md#how-many-fingerprints-and-why)).

### How are other wallets, smart accounts, and blockchains approaching post-quantum security?

Compare which keys authorize spending today and who can retire classical signatures: a hybrid glaux account spends classically until the holder executes `MIGRA` per network, whereas a native `n = 0` account uses post-quantum authorization from birth ([post-quantum comparison](comparison.md#post-quantum-comparison)).

## Choosing an account

See the [wallet comparison](comparison.md) for signing and recovery requirements, the [untouched-network scenario](comparison.md#common-untouched-network-recovery-scenario) summary, and [`e8-comparative-fixtures.md`](e8-comparative-fixtures.md) for the reproduced local Anvil comparative measurements.

### Can I convert an existing seed-phrase wallet (EOA) into glaux at the same address?

No on today's networks: a glaux address derives from its deployment and initial configuration, so migrating an EOA means transferring assets to the new glaux address (the [SDK](sdk.md#personal-vault-workflows) can plan an EOA sweep). EIP-7702 alone cannot retire the EOA's `secp256k1` key, while the opt-in [same-address EOA migration](eip7851-migration.md) contracts target draft EIP-7851 [2] and EIP-8151, which no network has activated yet.

## Limits and status

### Is glaux audited? Can I use it with real funds?

No—no external audit has been performed and the current candidate is for testing only. Mainnet use requires closing open assurance items, network qualification, canonical deployment, red-team review, and an external audit ([security policy](../SECURITY.md#audit-status-and-mainnet-policy), [milestones](milestones.md)).

### What does glaux intentionally leave out?

By design, the frozen core omits on-chain spending limits, biometrics, key roles, waiting periods, vetoes, L1 registries, remote locks, transaction privacy, MPC threshold signatures, single-key recovery, and project-paid gas. Clients and [opt-in modules](pq-daily-aggregation.md#4-spending-and-fee-isolation) can add spending limits on their own paths; see [declared limits](threat-model.md#declared-limits) and [non-goals](overview.md#non-goals).

### Can the account code be updated later?

Yes, per account only: the immutable core and entry contract have no administrator, and a holder can authorize a replacement core using two current post-quantum reserve keys ([Specification §8](spec/spec-part-03.md#8-code-upgrades)).

### What remains open for `v0.15.0`?

The [v0.15.0 milestone](milestones.md#v0150-milestone) and its [testnet qualification checklist](milestones.md#testnet-qualification-checklist) record the published [#46 recovery bundle](proofs/issue-46/README.md), [#47 read-only bundler and ERC-6492 probes](proofs/issue-47/live-v060-matrix.md), and the `0.12.0` npm release (`latest` and `alpha` dist-tags; publication of `0.15.0` to npm remains pending), and track remaining live cost measurements, funded bundler admission and inclusion, and physical-device qualification.

### What is the licence, and how can I contribute?

All glaux contract source files are MIT-licensed, with vendored dependency licences, the two test-only exceptions, and the patent notice listed in [licences](licences.md#contract-source). Contributions are welcome through issues and pull requests at `https://github.com/glaux-eth/glaux` ([contributing](../CONTRIBUTING.md)).

## Sources

| Ref | Source | URL | Accessed |
|---|---|---|---|
| [1] | ERC-7562, account abstraction validation scope rules | https://eips.ethereum.org/EIPS/eip-7562 | 2026-11-24 |
| [2] | EIP-7851 | https://eips.ethereum.org/EIPS/eip-7851 | 2026-11-13 |
