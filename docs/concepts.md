# Concepts

glaux is a self-custodial personal smart account for EVM networks with no seed phrase. A **hybrid** account is controlled by any two of three or four equal classical keys of any supported type, with an optional dormant `SLH-DSA-SHA2-128s` reserve that takes over only if the holder runs MIGRA; a **native PQ-only** account (`n = 0`) starts directly in `MODE_PQ` with two to four `SLH-DSA-SHA2-128s` keys ([Specification §1.1](spec/spec-part-01.md#11-intent), [post-quantum design](post-quantum.md)). The contracts depend on no app, device, or server and derive the same address on every eligible EVM network. Short definitions live in the [glossary](glossary.md), and the normative rules live in the [Specification](spec/README.md) (`v0.6.0` k1 testnet baseline; `v0.15.0` k2 candidate on `main`).

Creation with post-quantum fingerprints, certificates, `MIGRA`, built-in post-quantum spending, the PQ-only core upgrade channel, opt-in ERC-7579 modularity, and native `n = 0` PQ-only birth are implemented in the `v0.6.0` k1 contract baseline; formal cryptographic qualification remains open.

## Account, key slots, key types, and threshold

### The account and its immutable core

Each user **account** is a 52-byte EIP-1167 minimal proxy **clone** deployed at the account's address, delegating to a single immutable **account implementation** (`GlauxAccount`). To stay within the EVM contract size limit without adding an upgradeable proxy or an administrator, the immutable core is split into three contracts ([Specification §5.1](spec/spec-part-02.md#51-components-and-addresses)):

- `GlauxAccount` handles the dispatcher, ordinary spending, ERC-4337, ERC-1271, the zero-state guard and hybrid body of account initialization, receiving, and the built-in post-quantum spend.
- `GlauxCold` holds the bodies of infrequent operations (configuration changes, configuration publication through `SEL_PUBLISH` (`publishConfig`), certificates, MIGRA, post-quantum module changes, native `n = 0` PQ birth, post-quantum creation checks, and `SEL_UPGRADE` activation), reached by `GlauxAccount` via `DELEGATECALL` and never called on ordinary spending.
- `GlauxChecks` is a stateless, pure verification contract called via `STATICCALL` for post-quantum and cold-path validation; base classical spending and classical ERC-1271 never call either cold runtime. Forwarded ERC-1271 passes through the pinned static relay.

A stateless **entry contract** (`GlauxEntry`) creates the clone inside its first outgoing transaction. No component has an administrator, an owner, or a global switch. The account exposes 13 public ABI functions; the 11 compact core selectors enter `fallback` under a closed binary grammar that rejects calldata with even one byte too many or too few, while other non-empty calldata follows the bounded module dispatch rules ([Specification §5.6](spec/spec-part-02.md#56-compact-calldata-format)).

Receiving is always possible, including before the clone exists on a network. Empty calldata returns immediately without delegating, so 2,300-gas `transfer()` and `send()` calls succeed. The account answers ERC-721 and ERC-1155 receive hooks without writing state, and exposes an empty `tokensReceived` function without registering in ERC-1820 ([Specification §5.9](spec/spec-part-02.md#59-receiving-assets)).

### Key slots and threshold

glaux uses a fixed two-of-three or two-of-four **threshold** of equal keys (see [primitives](primitives.md)). Every hybrid account has three or four classical **key slots**; a native `n = 0` account has zero classical slots and requires two distinct current reserve keys out of two to four. Two signatures from two distinct slots are necessary and sufficient to authorize a **spend** or a classical **configuration change** ([Specification §1.2](spec/spec-part-01.md#12-requirements)).

In the immutable core, all key slots hold equal power. The core has no key roles, no hierarchy, no waiting periods, no on-chain spending limits, and no MPC threshold signatures ([Specification §1.3](spec/spec-part-01.md#13-non-goals)). Biometrics and device locks stay in the client. A client or an [opt-in module](pq-daily-aggregation.md#4-spending-and-fee-isolation) in `src/modules/` can enforce spending limits.

The contract enforces two structural checks on every classical quorum:

- **Distinct key material.** The two signing slots must hold distinct curve points or addresses, even across two different key types on the same curve. Placing the same key in two slots never counts as two signatures ([Specification §5.2](spec/spec-part-02.md#52-key-types)).
- **Per-slot vote binding.** Each classical signer signs a slot-bound vote committing to the operation digest, the account address, the voter's slot index, and the voter's authenticated slot hash in the pre-state ([Specification §5.7](spec/spec-part-02.md#57-signature-domains)).

**Limits.** One classical key cannot satisfy the built-in quorum. Before MIGRA, two stolen classical keys can spend and change the classical configuration (they cannot replace a post-quantum reserve of two or more fingerprints). With a single key, nothing can be recovered: built-in recovery requires two keys of the same group—two classical keys before MIGRA, or two reserve keys via MIGRA and post-quantum spending; see [keys left and what can be recovered](client-guidance.md#keys-left-and-what-can-be-recovered). The threat model assumes one holder who controls all three or four keys; multi-party or third-party keys sit outside the analysed model, and proving signature independence for correlated or third-party keys remains open assurance work ([Specification §10.1](spec/spec-part-04.md#101-assets-and-adversaries)).

### Key types: today and tomorrow

glaux uses mixed **key types** inside one threshold account (see [primitives](primitives.md)). Every slot holds one of four specified classical key types, and any combination is allowed, including all slots of the same type ([Specification §5.2](spec/spec-part-02.md#52-key-types)):

| Key type | Format | Designed for | Notes |
|---|---|---|---|
| Raw P-256 (`P256_RAW`) | 64-byte public key (`x \|\| y`) | Device secure elements and signers that sign raw P-256 digests | Uses the P-256 precompile at `0x100`, with a software P-256 verifier fallback. |
| WebAuthn P-256 (`P256_WEBAUTHN`) | 64-byte public key (`x \|\| y`) | Passkeys in password managers and FIDO2 security keys (for example YubiKey) | Reconstructs `clientDataJSON` around the challenge, requires user-presence and user-verification flags, caps `clientDataJSON` at 2,048 bytes, and ignores `rpIdHash` and `signCount`. |
| Raw secp256k1 (`SECP256K1_RAW`) | 20-byte address | Software keys managed by a client | Verifies EIP-2098 compact signatures via `ecrecover`. |
| secp256k1 with an EIP-712 envelope (`SECP256K1_EIP712`) | 20-byte address | Software and hardware wallets | Signs a flat, readable EIP-712 struct for each role (for example `GlauxSpendVote` or `GlauxConfigVote`) under the domain `"Glaux"`, version `"1"`, account address, no `chainId`, so wallets can display the operation fields and sign chain-agnostic operations directly; the blind digest wrapper of earlier releases is removed ([client guidance](client-guidance.md#readable-typed-data-for-key-type-4)). |

For P-256 verification, the account calls the network's **P-256 precompile** at address `0x100` (EIP-7951 on Ethereum, RIP-7212 on rollups) and accepts a result only if it returns an exact 32-byte word equal to `1`. If `0x100` rejects the signature, the account runs a two-vector presence probe on `0x100` (a known valid vector and the same vector with one digest bit flipped) and treats the rejection as final only when `0x100` accepts the valid vector and rejects the flipped one; otherwise it falls back to the `P256_SOFT_HASH`-pinned **software P-256 verifier**. Limit: the account trusts a `0x100` backend that returns `1` on the user's signature directly ([Specification §10.1](spec/spec-part-04.md#101-assets-and-adversaries)).

**What the account accepts today vs. tomorrow.** The four classical key types form a closed list: the contract rejects any other type value, and the specification defines no path to add a new classical key type to an existing account. Openness to future cryptographic schemes lives in the post-quantum phase: after MIGRA, an optional **module** installed by two post-quantum keys can add a cheaper everyday post-quantum scheme such as an ML-DSA verifier backed by a precompile. Today only SLH-DSA-SHA2-128s is accepted in the reserve, no future everyday scheme is qualified yet, and compatibility of specific device and wallet products remains unverified ([Specification §6.5](spec/spec-part-02.md#65-spending-after-migra)).

### Concrete examples

- **Personal account with independent exit.** A person configures four slots at creation (or adds the fourth later): a phone key and synchronized passkey for everyday convenience (`A+B`), plus two independent signers stored separately (`C+D`) so losing both everyday paths does not strand the account. *Limits:* two keys usable from one unlocked phone or sync account form a single compromise domain; specific product compatibility is not verified ([recovery walkthrough](recovery-walkthrough.md)).
- **Three-key personal account without a seed phrase.** A person configures three slots: a passkey on a phone, a key on a second device, and a FIDO2 security key (for example YubiKey) kept separately. Any two sign a spend; none alone can move funds. Devices that can hold an SLH-DSA key register a post-quantum fingerprint at creation. *Limits:* losing two of three classical keys leaves one classical key, so recovery then requires two usable keys in a post-quantum reserve via `MIGRA`; specific product compatibility is not verified.
- **Hardware-wallet multisig on every network.** A holder puts two hardware wallets and a passkey — or three hardware wallets — in one account, with the wallets signing through the EIP-712 envelope. The account keeps the same address everywhere without per-network owner setup. *Limits:* most hardware wallets cannot hold SLH-DSA keys today, leaving such an account with reduced post-quantum protection; specific wallet compatibility is not yet verified.
- **Separate-key custody outside the single-holder profile.** While technically any three or four distinct keys can participate, multi-party or third-party-supplied keys sit outside the analysed single-holder threat model because correlated-key independence remains open ([Threat model](threat-model.md)).

## Configuration commitment and openings

A glaux account does not store its public keys in contract storage. Instead, it keeps a minimal fixed storage footprint ([Specification §5.4](spec/spec-part-02.md#54-state-word)):

- **State word** (`STATE_SLOT`, 32 bytes): packs the 40-bit spend **nonce**, the 16-bit **change counter** (`updateNonce`), five status flags (`MODE_PQ`, `LOCK`, `ROTATED`, `UPGRADED`, `ANCHORED`), and the high 192 bits of the **configuration commitment** (`commitmentHigh`). A hybrid birth writes `ANCHORED | ROTATED` and `commitmentHigh`. A native `n = 0` birth writes `ANCHORED | MODE_PQ` with `ROTATED` clear and `commitmentHigh == 0`, because no classical configuration exists to open.
- **Post-quantum root** (`PQ_ROOT_SLOT`, 32 bytes): stores the full 256-bit hash of the **post-quantum reserve** and its 32-bit **epoch**.
- **Publication marker** (`PUBLISHED_SLOT`, 32 bytes): tracks whether the current `(updateNonce, pqEpoch)` state has already been published on this copy via `publishConfig`.
- **Module record** (`MODULE_SLOT`, `MODULE_HASH_SLOT`, `INIT_POLICY_SLOT`): the module address and `moduleEpoch`, its expected code hash, and its initialization policy hash. They stay zero until a native birth commits a nonzero module, `OP_SET_MODULE` or MIGRA installs one, or `pqSetModule` changes it. The two scheme slots of the upgrade channel (`PQ_SCHEME_SLOT`, `PQ_SCHEME_HASH_SLOT`) complete the eight slots that the module return guard checks ([Specification §5.10](spec/spec-part-02.md#510-dispatch-and-standard-interfaces)).

An ordinary classical spend reads and writes only the single state word and never reads post-quantum storage. Keys stay off chain until they sign; once a classical key signs, its public key becomes visible in calldata, just as an externally owned address reveals its public key on its first transaction ([Specification §5.5](spec/spec-part-02.md#55-write-invariants)).

The **configuration commitment** `c` hashes the entire **configuration** with distinct domain tags (`0x10`, `0x11`, `0x12`) outside the key-type range `1..4` ([Specification §5.3](spec/spec-part-02.md#53-configuration-commitment)):

```text
slotHash(kind, key) = keccak256(kind || key)
pqRoot              = 0                                                      if all four fingerprints are 0 (pqEpoch = 0)
                    = keccak256(0x12 || pqEpoch || keyId[0..3])              otherwise (pqEpoch >= 1)
X                   = keccak256(0x11 || pqRoot || salt)                      (salt = 0 at creation; signed newSalt on changes)
c                   = keccak256(0x10 || n || slotHash[0..n-1] || X)          (hybrid birth: n in {3, 4})
c                   = keccak256(0x10 || 0x00 || module || moduleCodeHash
                                || initPolicyHash || X)                      (native birth: n = 0, m in 2..4)
```

At native birth, the optional initial module triple (`module`, `moduleCodeHash`, `initPolicyHash`) enters the address commitment. An all-zero triple means no module.

Every operation supplies an opening that proves it matches the account's stored state ([Specification §5.3](spec/spec-part-02.md#53-configuration-commitment)):

- **Curve opening** (ordinary spends, classical changes, ERC-4337, ERC-1271): reveals `kind` and `key` for the two signing slots, passes the other slots as 32-byte `slotHash` values, and includes `X` as an opaque 32-byte value. The contract rebuilds `c` and checks its high 192 bits against `commitmentHigh`.
- **Hash opening** (creation, `publishConfig`, standalone certificates before `MIGRA`): passes all `slotHash` values, `pqEpoch`, all four fingerprints, and `salt`. The contract checks both the commitment and the full 256-bit `PQ_ROOT_SLOT`.
- **Post-quantum opening** (`MIGRA`, certificates prefixed to `MIGRA`, post-quantum spends, module changes, and certificates after `MIGRA`): passes only `pqEpoch` and the four fingerprints, verified directly against the full 256-bit `PQ_ROOT_SLOT` without opening the classical commitment.

**Example: how a spend opens a three-key account.** Suppose slots 0 and 2 sign a transfer. Calldata reveals the key type and public key of slot 0 and slot 2, includes `slotHash[1]` as an opaque hash, and includes `X` as 32 opaque bytes. `GlauxAccount` computes `slotHash[0]` and `slotHash[2]`, hashes them with `slotHash[1]` and `X` to obtain `c`, verifies the high 192 bits against `commitmentHigh`, checks that slot 0 and slot 2 hold distinct key materials, verifies both slot-bound votes, increments `nonce`, sets `LOCK`, executes the calls, clears `LOCK`, and emits `Executed(digest)` ([Specification §7.1](spec/spec-part-03.md#71-native-spending)).

**Limits.** Before a clone is initialized on a network, the binding to its configuration is the 160-bit CREATE2 address; after creation, classical openings are checked against 192 bits of `c`, while the post-quantum root is always compared across all 256 bits so a 192-bit commitment collision cannot swap a reserve of two or more fingerprints. Counters refuse overflow before incrementing: each account copy accepts at most `2^40 - 1` spends and `2^16 - 1` (65,535) classical configuration changes. After MIGRA, the classical commitment is no longer updated; clients read the live post-quantum state from `pqRoot()` and `PqChanged` events ([Specification §5.4](spec/spec-part-02.md#54-state-word)).

## Creation inside the first transaction

### Same address on every EVM network

glaux uses deterministic CREATE2 deployment committing to the initial configuration (see [primitives](primitives.md)). In the canonical deployment design (canonical salts remain unpublished), the immutable core (`GlauxAccount`, `GlauxCold`, `GlauxChecks`), verifiers (`P256SoftVerifier`, `GlauxSlhVerifier`), and `GlauxEntry` are deployed through the **deterministic deployment proxy** (`0x4e59b44847b379578588920cA78FbF26c0B4956C`) with fixed published salts and reproducible bytecode locked by code hashes; no constructor reads `chainId`, block data, or `msg.sender` ([Specification §5.1](spec/spec-part-02.md#51-components-and-addresses)).

Each user account is deployed at:

```text
account = address(keccak256(0xff || PROXY || c || INIT_HASH)[12:])
```

where `c` is the initial configuration commitment (hybrid or native, see above) and `INIT_HASH` is the keccak256 hash of the clone creation bytecode pointing to `GlauxAccount`. The creation `salt` inside `X` is zero. For a fixed deployment, a client can recompute `c` and the address from the ordered classical slots and reserve fingerprints on a hybrid account, or from the reserve fingerprints and initial module triple on a native account; the payer has no effect on the address ([Specification §5.3](spec/spec-part-02.md#53-configuration-commitment)).

### Atomic creation without a root key

glaux uses atomic initialization inside the first outgoing operation with a proof of possession from every registered key (see [primitives](primitives.md)), with no seed phrase, deployer key, or root key ([Specification §5.8](spec/spec-part-02.md#58-atomic-creation-with-full-proofs)).

When the account performs its first outgoing operation on a network, the transaction calls `GlauxEntry` with `c`, the creation segment, and the calldata of the first operation. The creation segment carries the hash opening, one classical **creation proof** per key slot, and one SLH-DSA **creation proof** per nonzero fingerprint. Each proof signs a domain-separated digest bound to the account address, the full commitment `c`, its slot or reserve position, and its key hash.

In a single transaction, `GlauxEntry` deploys the clone if it does not yet exist, calls `initialize` if `ANCHORED` is not set, and forwards the first operation with `msg.value`. For a hybrid birth, `initialize` verifies exact encoding, zero creation salt, canonical epoch (`0` for zero fingerprints, `1` for one to four), distinct nonzero fingerprints, the CREATE2 match against `c`, non-zero secp256k1 addresses, slot hashes, pairwise distinct classical key materials, every classical creation proof, and every post-quantum creation proof. Only if every check succeeds does it write `PQ_ROOT_SLOT` and `STATE_SLOT` (turning on `ANCHORED` and `ROTATED`), emit `Configured`, and emit one `Discover` per classical slot. If any check or the forwarded call reverts, the whole transaction reverts and leaves no state behind.

A native `n = 0` creation segment carries a post-quantum opening, the initial module triple, and one SLH-DSA creation proof for each of its two to four nonzero fingerprints, with no classical slot or proof. `initialize` checks zero salt, epoch `1`, at least two distinct fingerprints, a well-formed module triple, the CREATE2 match, and every proof. It then writes `PQ_ROOT_SLOT`, the state word `ANCHORED | MODE_PQ` (`ROTATED` clear, `commitmentHigh == 0`), and the module record with `INIT_POLICY_SLOT`. It emits `Configured` with `n = 0` and then `Migrated` with the module triple, and no `Discover`. The account spends with two reserve keys from its first transaction and never needs MIGRA.

**Example: creating once, reusing everywhere.** Suppose an account receives funds on Base before any contract exists at its address there. When the user later sends a transfer on Base, the wallet submits the creation segment and the transfer together to `GlauxEntry`. The clone is created, initialized, and executes the transfer in one transaction, designed for one user confirmation that has not yet been verified on real signing devices. Because creation proofs carry no `chainId` and no expiry, a client can later read that exact creation segment from the Base transaction and reuse it to initialize the same address on Arbitrum without new signatures — even after the original creation keys have been replaced ([Specification §7.9](spec/spec-part-03.md#79-recovery)).

**Limits.** Funds sent to an address before creation can become inaccessible if the required creation proofs can no longer be produced; clients should display a receiving address only after all creation signatures are collected, and never display the shared implementation address as a destination. Anyone can deploy an uninitialized clone or submit someone else's valid creation data, but neither grants authority: only the committed configuration can be installed, and an uninitialized clone refuses every spend and configuration operation. Creation with one or more post-quantum fingerprints uses the **native path** via `GlauxEntry` only, because ERC-4337 mempool rules cannot admit SLH-DSA signatures and verification. On the ERC-4337 path (zero fingerprints), an attacker who deploys the clone first can force the user to re-sign one ordinary user operation once per network, without changing authority. Finally, a network can operate the account only after the canonical contracts and conforming precompiles are deployed and qualified there; account creation is planned on Ethereum, Base, and Arbitrum, and no network is qualified yet ([Specification §10.4](spec/spec-part-04.md#104-limits-and-qualification-gates)).

## Key changes, the fourth key, lazy delivery, and lagging networks

### Replacing keys with proof of possession

glaux uses on-chain **possession proofs** for every incoming key (see [primitives](primitives.md)). To replace a classical key (`REPLACE`), two current keys sign their slot-bound votes on the configuration digest, and the incoming key signs the base configuration digest as a possession proof without counting as one of the two current signers. Before accepting the change, the contract verifies that the incoming key material does not match any other existing slot, including paired key types on the same curve. Every classical change carries a fresh signed `newSalt` and increments `updateNonce` by `1` ([Specification §7.4](spec/spec-part-03.md#74-key-replacement-and-deferred-delivery)).

### The optional fourth key

Register three or four classical keys at creation; each registered slot signs its own `BIRTH` proof. `ADD` works only on slot 3 of a three-key account, requiring two current signatures plus a possession proof from the incoming key ([Specification §7.6](spec/spec-part-03.md#76-fourth-key-addition-and-removal)).

The fourth key has the same power as the other three, and the threshold stays two. With four keys, any two still act, so the account tolerates the loss of two keys; two stolen keys can still spend, as with three. `REMOVE` removes only slot 3 of a four-key account, requires two current signatures, and leaves the post-quantum reserve untouched. To drop a different slot, the client removes slot 3 and then replaces the dropped slot with the key that was in slot 3 (two changes, designed for one user confirmation; not yet verified on real signing devices). No operation takes an account to two or to five keys.

### Lazy delivery and lagging networks

glaux uses chain-agnostic configuration updates with **lazy delivery** (see [primitives](primitives.md)). Classical configuration changes carry no `chainId` and no expiry: a change signed once is valid on every EVM network, including networks added later, and `updateNonce` forces every copy to apply changes in one strict order ([Specification §7.4](spec/spec-part-03.md#74-key-replacement-and-deferred-delivery)).

A **lagging network** is a network copy that has not yet received one or more signed changes. Rather than submitting transactions on every network at the time of a key rotation, the user can deliver pending changes on a lagging network only when they next act there; wallets that prioritize shrinking the stale-key window over saving upfront gas can equally deliver signed changes immediately on active networks via `config`. The combined operation `updateAndSpend` applies one or more pending change blocks in order and then executes the spend against the updated configuration, all in one transaction.

**Example: replacing a lost phone across three networks.** A user holds funds on Ethereum, Base, and Arbitrum. Their phone is lost. Using their two remaining keys, they sign one `REPLACE` block (`updateNonce = 1`) and submit it on Base. Ethereum and Arbitrum are now lagging networks: Base recognises the new key immediately, while Ethereum and Arbitrum still hold the pre-change commitment. When the user later sends a payment on Arbitrum, their wallet submits `updateAndSpend` containing the already-signed `REPLACE` block followed by the spend signed with the current keys. Arbitrum updates to `updateNonce = 1` and executes the payment in one transaction, with no new signature for the key change.

### Recovery from the chain without a server

With any two valid keys of the active group, the holder replaces lost keys and delivers signed changes to lagging networks without app history or a project server ([Specification §7.9](spec/spec-part-03.md#79-recovery)). `Configured`, `KeyChanged`, and `PqChanged` locate the signed transaction calldata; hybrid copies in classical mode can also be located by slot hash through `Discover` logs after passing the three pinned-block checks in [client guidance](client-guidance.md#12-verify-discover-candidates-before-trusting-them). Send permissionless `publishConfig` standalone, never batched ([client guidance](client-guidance.md#9-send-publishconfig-on-its-own)); native `n = 0` accounts emit no `Discover` and never accept `publishConfig`, so recover them from a retained address or `BirthSegment`.

**Limits.** Old keys remain valid on lagging networks until updated; signing conflicting changes for the same `updateNonce` forks networks (journal before signing); and lost public artifacts combined with pruned RPC history can block recovery ([Specification §10.4](spec/spec-part-04.md#104-limits-and-qualification-gates)).

## Fingerprints, post-quantum reserve, certificates, and MIGRA

glaux supports both hybrid accounts with a dormant `SLH-DSA-SHA2-128s` reserve committed at creation (switching via user-decided `MIGRA` with no server, hard fork, or address change) and native `n = 0` PQ-only accounts that start in `MODE_PQ` from block 0 ([post-quantum design](post-quantum.md), [Specification §6.1](spec/spec-part-02.md#61-reserve-at-creation)).

- **Reserve governance.** Four independent fingerprint positions plus a monotonic 32-bit `pqEpoch` form the full 256-bit `PQ_ROOT_SLOT`. Below two fingerprints, two classical keys can add fingerprints into empty slots (`INIT_RESERVE`, each with an SLH-DSA possession proof); once `m >= 2`, classical keys can never modify the reserve, and only chain-agnostic `pqCert` certificates signed by two current reserve keys can rotate it ([post-quantum design](post-quantum.md#certificates-and-conservative-additions)).
- **MIGRA and post-migration spending.** Only the holder triggers `MIGRA` with two current reserve keys (no `chainId`, no expiry, no classical precompiles, up to four leading certificates). On each copy where `MIGRA` lands, classical paths shut off permanently while the address stays unchanged, and spending continues through built-in two-key `pqSpend` (while `UPGRADED` is clear) or an optional code-hash-pinned post-quantum module ([post-quantum design](post-quantum.md#migra-who-when-and-what-changes)).
- **Declared limits.** A hybrid account stays exposed to classical curve breaks until `MIGRA` lands on each network (there is no automatic alarm); losing one key of a two-fingerprint reserve ends post-quantum authority; and formal QROM proofs remain open ([post-quantum design](post-quantum.md#declared-risks-operational-limits-and-deferred-proofs)).

For total fees across operations, see the [cost comparison](comparison.md#cost-comparison).

## Submitters, spending batches, and integration ports

### Submitter

Because a glaux account is a smart contract clone with no externally owned private key, a **submitter** must send each transaction on the network where the account acts: a **relayer**, an ERC-4337 **bundler**, or another account controlled by the user. The account itself can bear the gas cost in that network's native currency: on the ERC-4337 path, the bundler submits the outer transaction and fronts its gas, EntryPoint uses the account's deposit or the paymaster's deposit, and the account attempts to cover a nonzero shortfall from its native balance only if it is anchored (initialized), no paymaster is present, and EntryPoint requests the top-up; on the native path, the sender fronts the gas and the signed batch can include an ordinary call that refunds that sender, with no dedicated refund mechanism. The contracts have no cross-network gas payment, and the project does not subsidize gas or require any specific service ([Specification §1.3](spec/spec-part-01.md#13-non-goals)).

A submitter cannot forge signatures, alter the signed batch, or reorder configuration changes (`updateNonce` enforces strict order). A submitter can only censor a transaction or delay a spend within its signed **expiry** ([Specification §10.1](spec/spec-part-04.md#101-assets-and-adversaries)).

### Native spending batches

On the **native path**, a **spend** executes an ordered **batch** of plain `CALL`s — never `DELEGATECALL` — authorized by two classical keys over a digest binding `chainId`, account address, `nonce`, expiry, and each call's target, value, **minimum call gas**, and data hash ([Specification §7.1](spec/spec-part-03.md#71-native-spending)). All calls succeed or revert atomically under a reentrancy `LOCK`, the gas guard checks each call's signed minimum call gas before calling, and refunding a relayer is simply an ordinary call in the batch.

**Limits.** Replay isolation across networks relies on distinct `chainId` values, and `minCallGas` protects the gas budget supplied to each callee rather than its application outcome ([Specification §10.4](spec/spec-part-04.md#104-limits-and-qualification-gates)).

### ERC-4337 (bundlers and paymasters)

glaux implements **ERC-4337** through **EntryPoint** v0.7 (`0x0000000071727De22E5E9d8BAf0edAc6f37da032`, fixed in immutable code) as an optional convenience while the native path stays available ([Specification §7.2](spec/spec-part-03.md#72-erc-4337-spending)). Two classical keys sign `userOpHash` and an expiry, and execution rechecks `expectedConfig` and `expectedUpdateNonce` before running any call.

**Limits.** `GlauxEntry` intentionally omits a `senderCreator` check (preserving native creation and ERC-6492 simulation), creation with post-quantum fingerprints uses the native path only, and live bundler admission/inclusion for P-256 validation remains open after read-only Sepolia estimates ([PQ/AA matrix](pq-aa-matrix.md)).

### ERC-1271 and ERC-6492 (gas-free sign-in)

glaux implements **ERC-1271** so sites can check a two-key signature (`chainId`, message hash, non-zero expiry) via a free `eth_call`; after MIGRA, `isValidSignature` answers only through an admissible post-quantum module and otherwise returns `0xffffffff` ([Specification §7.3](spec/spec-part-03.md#73-message-signatures)). For undeployed accounts, `GlauxEntry` supports **ERC-6492** simulation (passing local E2E and Sepolia `eth_call` probes; external third-party verifiers remain open, and accounts with fingerprints stay outside ERC-6492).

**Limit.** A signed message leaves no on-chain nonce trace; clients must display it as an authorization.

### Core upgrade channel

The v0.6.0 k1 core lets two distinct current SLH-DSA reserve keys authorize a single replacement core at the same account address. The signed authorization binds the destination, exact runtime hash, increasing epoch, expiry, full PQ root, and account. The destination must return the expected layout sentinel. Each upgrade replaces the previous target. Canonical deployment and replacement core qualification remain pending. [Specification §8](spec/spec-part-03.md#8-code-upgrades)

## Where to go next

- [Overview](overview.md) — architectural summary of the full design.
- [Primitives](primitives.md) — detailed catalogue of every mechanism with prior-art references.
- [Keys and signatures](keys-and-signatures.md) — key types, WebAuthn rules, EIP-712 envelope, and signing domains.
- [Multi-chain](multichain.md) — address derivation, lazy delivery, lagging networks, and chain recovery.
- [Post-quantum](post-quantum.md) — fingerprints, reserve governance, certificates, MIGRA, and limits.
- [Threat model](threat-model.md) — adversary classes, guarantees, and declared limits.
- [Client guidance](client-guidance.md) — safeguards for wallets integrating glaux.
- [Glossary](glossary.md) — alphabetical definitions of public terms.
- [Milestones](milestones.md) — release status, phases, and public roadmap.
- [Specification](spec/README.md) — normative specification (`v0.15.0` release with the local k2 candidate and the live `v0.6.0` k1 testnet baseline).
