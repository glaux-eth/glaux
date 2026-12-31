# Multi-chain operation

A glaux account has the same address on EVM networks that meet the [chain qualification requirements](add-a-chain.md#1-qualify-the-endpoint), including Ethereum CREATE2 semantics, the pinned deterministic deployment proxy, and support for the deployment bytecode. This also applies to qualifying future networks, with no central registry on Ethereum L1, no bridge, and no project server. Configuration changes, post-quantum certificates, and the post-quantum migration (MIGRA) are chain-agnostic messages: the holder signs them once and anyone can deliver them immediately or lazily to each network in order ([Specification §5.7](spec/spec-part-02.md#57-signature-domains)). Given the account address or its creation data (`BirthSegment`), any client can recover the account state and published history from chain data, as long as an RPC endpoint still serves the historical logs and calldata, without an app's private history or a project backend ([Specification §7.9](spec/spec-part-03.md#79-recovery); see [recovery walkthrough](recovery-walkthrough.md)).

Lazy delivery has declared trade-offs: until a signed change reaches a lagging network, the old keys remain valid there, and signing conflicting changes for the same counter or root forks the networks ([Specification §10.4](spec/spec-part-04.md#104-limits-and-qualification-gates)).

## Live Tier 1 Testnets (`v0.6.0` pre-canonical candidate, `canonical: false`)

On 2026-12-17 the frozen core passed live P-256 precompile, deployment, and runtime-codehash verification across four Tier 1 testnets. The [candidate manifest](../deploy/glaux-k1-testnet-candidate.json) records their chain IDs, the shared clone init hash, and the NICK factory.

| Network | Chain ID | Deployment record |
| --- | ---: | --- |
| Ethereum Sepolia | 11155111 | [11155111.json](../deploy/chains/11155111.json) |
| Arbitrum Sepolia | 421614 | [421614.json](../deploy/chains/421614.json) |
| Base Sepolia | 84532 | [84532.json](../deploy/chains/84532.json) |
| OP Sepolia | 11155420 | [11155420.json](../deploy/chains/11155420.json) |

### Shared CREATE2 addresses

| Role | Contract | Address on all four testnets |
| --- | --- | --- |
| F | `P256Verifier` | `0xA8Aa7d6525aB427D1A4a51cE2a4b2ad7D97d6EF3` |
| V | `GlauxSlhVerifier` | `0x8E54Ce06A80620061bf0c54251F5F888b800CAf9` |
| C | `GlauxChecks` | `0xD09dfd9DAEF8A1c6b89b54c759351913917D3a2d` |
| R | `GlauxCold` | `0x3b7A0Ba150d21F5081Ad382E325D26a9536882da` |
| I | `GlauxAccount` | `0x91cc8B13A3860F6b35DDb2E6860825E833b0dC06` |
| Entry (`E` in chain records) | `GlauxEntry` | `0x1338667649bBfb818ee6d9F938CF34C3f722b79f` |

### Deployment transactions

The broadcasts reused the existing matching `F` and `V` deployments on Ethereum, Arbitrum, and Base Sepolia. On OP Sepolia the broadcast deployed all six contracts.

| Chain ID | Role | Transaction hash |
| ---: | --- | --- |
| 11155111 | C | `0x40c9371f84f58b527888b11f32c2fac313d9f9bccde74ba7f38bf785cceff657` |
| 11155111 | R | `0xef42532346dc9f7bb669d11873068e8f98d6dfbdf8cf1c8462dc4d39528fc389` |
| 11155111 | I | `0x7a6ba77d49f9343e76aec08dac50e6c8239e668e4585fe1b99c4ce8a4a72cad8` |
| 11155111 | Entry | `0x5172b80db881cea248668d97c5e67001560b78e50d40d534d4c6a8c516aed9ef` |
| 421614 | C | `0x718285fef4eed20937597ac0be2502635920b4d020e5fc5f16540d863670bb69` |
| 421614 | R | `0xc30816e2cc203446fa1e2e1527ca0df6c52aeeb2b8cbec76ef0b1782c3283a79` |
| 421614 | I | `0x64ad00488b5e91edf56649457ce2ff772fc644948556f5499c14e19ccac25350` |
| 421614 | Entry | `0xdea3a40e36aa52411140f2faa97fd9261faba8f548925f74b07a06812781f306` |
| 84532 | C | `0x8c728af19c0447f5e900318f0a961b500b837f9ac0b2dfc11d1267db83a127ff` |
| 84532 | R | `0x4bb4cacd0f3aac9767be5aff4d1ad1b0be39062b7f639979b9be07149b172ac0` |
| 84532 | I | `0x04e7b3fc03cd7ffb4038a03edd40b9a0fdd32bd9fcc7e1512f486105a3e9303e` |
| 84532 | Entry | `0x8651957abc16041dc8ddf7cf5a477c8c8aa2543c0bc0623f5ad7f238525aad6c` |
| 11155420 | F | `0xcf7d8c6dd29ee5c50631d525fcea0fe978dfaeb104bb7e98a66126e07d976a79` |
| 11155420 | V | `0xb82239c15ced17692d17b1149abca3f78b0e1a3f8e5a50a42ad3e6a596105e33` |
| 11155420 | C | `0x0628338af4baff816e69ebb2063452cdec303b63f7c5e370c8f75e55e782a3c5` |
| 11155420 | R | `0x56cbb51f45d838dc2da9e4586c6651e127c24f3ca67943a9f52c7ba4318e463a` |
| 11155420 | I | `0xe376a93d4559e857a82adcdc779de761e4c76514f86fb90f57e5f9194b26f745` |
| 11155420 | Entry | `0x5cb3d4b67912cd1f3ad8b8c9c00e13465b0ca204f5abe66a39df3b03d2130dd9` |

### Verify the records and runtime code

From the repository root (with the Python testnet dependencies and Foundry installed), set `CHAIN_ID` and `RPC_URL` for one of the testnets, `ADDRESS` to a contract address above, and `TX` to a deployment hash above. Compare the output of `cast keccak` with that role's `verified_codehashes` entry in the chain record. In the commands below, `--networks op-sepolia` is an example: substitute the testnet you chose.

```bash
python3 -m scripts.testnet.deploy_dag --manifest deploy/glaux-k1-testnet-candidate.json --chain-id "$CHAIN_ID" --validate-record "deploy/chains/$CHAIN_ID.json"
python3 -m scripts.testnet.qualify_network --networks op-sepolia --manifest deploy/glaux-k1-testnet-candidate.json
cast code "$ADDRESS" --rpc-url "$RPC_URL" | cast keccak
cast receipt "$TX" --rpc-url "$RPC_URL" contractAddress status
```

A software-signer recovery proof across Ethereum Sepolia and Arbitrum Sepolia ([Issue #46](proofs/issue-46/README.md)), read-only four-Sepolia bundler and ERC-6492 probes ([Issue #47](proofs/issue-47/live-v060-matrix.md)), and the `0.12.0` npm release (`latest` and `alpha` dist-tags; publication of `0.15.0` to npm remains pending) are published. Live cost benchmarks, funded bundler submission and inclusion, and physical-device qualification remain on the [`v0.15.0` milestone](milestones.md#v0150-milestone) and its [testnet qualification checklist](milestones.md#testnet-qualification-checklist).

## Address derivation

The initial configuration determines the account address on each eligible network ([Specification §5.1](spec/spec-part-02.md#51-components-and-addresses)). See the [primitive catalogue](primitives.md#summary).

### Shared contracts and deterministic deployment

In the canonical deployment design, every shared component of glaux is deployed through the deterministic deployment proxy (`0x4e59b44847b379578588920cA78FbF26c0B4956C`) with fixed published salts (canonical salts and manifests remain unpublished), and no constructor reads `chainId`, block number, balance, or `msg.sender` ([Specification §5.1](spec/spec-part-02.md#51-components-and-addresses)).

The six shared contracts are published per network in dependency order:

1. `GlauxSlhVerifier` (Pure SLH-DSA-SHA2-128s verifier) and `P256Verifier` (software P-256 verifier).
2. `GlauxChecks` (pure verification contract of the immutable core, referencing `P256Verifier` and `GlauxSlhVerifier`, and checking their deployed code hashes against `P256_SOFT_HASH` and `SLH_VERIFIER_HASH`).
3. `GlauxCold` (cold operation bodies of the immutable core, checking the deployed code hashes of `P256Verifier` and `GlauxChecks`).
4. `GlauxAccount` (immutable account implementation, checking the deployed code hashes of `P256Verifier`, `GlauxCold`, and `GlauxChecks`).
5. `GlauxEntry` (stateless entry contract that creates an account inside its first operation, serves as the ERC-4337 factory, and is designed to serve as the factory that ERC-6492 verifiers call).

The constructors of `GlauxChecks`, `GlauxCold`, and `GlauxAccount` inspect `EXTCODEHASH` only to accept or revert; the read value never enters the runtime bytecode, immutables, or clone init hash. Anyone can deploy these six contracts on a new EVM network from the published release manifest and obtain the exact same addresses, with no administrator, no owner, and no permission from the project.

Deployed bytecode must be reproducible from source alone (`solc 0.8.28`, optimizer enabled with 10,000 runs, metadata hash disabled, `evm_version = "prague"`, legacy pipeline; `solc 0.8.21` for the vendored software P-256 verifier), enforced by the CI code-hash lock.

### Account clone and configuration commitment

Each user account is a 52-byte EIP-1167 minimal proxy clone of `GlauxAccount`, deployed via the deterministic deployment proxy with `CREATE2` salt equal to its initial configuration commitment `c` ([Specification §5.1](spec/spec-part-02.md#51-components-and-addresses)):

```text
INIT_HASH = keccak256(cloneInitCode(GlauxAccount))
account   = address(keccak256(0xff || PROXY || c || INIT_HASH)[12:])
```

For classical birth (`n = 3` or `4`), the configuration commitment `c` commits to the classical key slots, the post-quantum reserve, and a salt ([Specification §5.3](spec/spec-part-02.md#53-configuration-commitment)):

```text
slotHash(kind, key) = keccak256(uint8(kind) || key)
keyId               = keccak256(slhPublicKey)            // 0 for an empty position
pqRoot              = 0                                  // when all four keyIds are 0 (pqEpoch = 0)
                    = keccak256(0x12 || uint32(pqEpoch) || keyId[0] || keyId[1] || keyId[2] || keyId[3])
X                   = keccak256(0x11 || pqRoot || salt)  // salt = 0 at creation
c                   = keccak256(0x10 || uint8(n) || slotHash[0] || ... || slotHash[n-1] || X)
```

Key properties of this derivation ([Specification §5.3](spec/spec-part-02.md#53-configuration-commitment)):

- **Any supported hybrid key mix.** `n` is 3 or 4 across the four closed classical key types, with distinct preimage tags (`0x10`, `0x11`, `0x12`); see [Keys and signatures](keys-and-signatures.md).
- **Post-quantum ready from day one.** Up to four SLH-DSA-SHA2-128s fingerprints enter `pqRoot` and the address at creation so the holder can migrate via MIGRA without changing address; until MIGRA lands on a hybrid copy, spending stays classical ([Post-quantum design](post-quantum.md)).
- **Zero creation salt.** Creation requires `salt = 0`, so the ordered initial slots and reserve fingerprints (or reserve and initial module triple for native `n = 0` birth) determine the address with no extra secret to back up.
- **Payer independence.** Who submits creation and how gas is paid never enter the address derivation.

**Native PQ birth (`n = 0`).** The commitment binds the reserve and initial module triple (`keccak256(0x10 || uint8(0) || initialModule || initialModuleCodeHash || initPolicyHash || X)`); to keep identical addresses across networks when module code hashes are chain-specific, zero all three module fields at birth and install per-network modules afterward via `SEL_PQ_MODULE` ([post-quantum design](post-quantum.md#native-pq-only-birth-n--0)).

### Receiving before creation and reusing creation data

An account can receive native currency and tokens at its deterministic address before any copy is deployed on a network; empty calldata returns immediately from the 52-byte clone (2,300-gas stipend safe), and deployed copies answer ERC-721, ERC-1155, and `pure` ERC-777 `tokensReceived` hooks without ERC-1820 registration ([Specification §5.9](spec/spec-part-02.md#59-receiving-assets)).

Account creation runs atomically inside the first outgoing transaction through `GlauxEntry`, which deploys the clone if missing, calls `initialize` with the full `BirthSegment`, and forwards the first operation in a single call. Because creation proofs omit `chainId` and expiry, the same `BirthSegment` can be extracted from one network and replayed on another network years later with no new signatures ([Specification §5.8](spec/spec-part-02.md#58-atomic-creation-with-full-proofs)).

Declared limits on address derivation and creation ([Specification §10.4](spec/spec-part-04.md#104-limits-and-qualification-gates)):

- **Permissionless creation gives no authority.** Anyone can deploy an uninitialized clone or deliver a valid signed creation, but `initialize` accepts only the exact committed configuration and all required proofs.
- **Commitment binding strength.** Binding is 160 bits (`CREATE2`) before initialization and 192 bits for classical openings after hybrid initialization, while `pqRoot` is always checked at 256 bits.
- **Pre-creation funds risk.** Funds sent before creation can become inaccessible if creation proofs were never published and can no longer be produced.
- **Implementation address.** Funds sent by mistake to `GlauxAccount` cannot be used by any account.
- **Creation with post-quantum fingerprints.** Uses the native `GlauxEntry` path only because SLH-DSA proofs exceed ERC-7562 [[4]](#sources) mempool limits ([Specification §7.2](spec/spec-part-03.md#72-erc-4337-spending)).

## Signed-once changes and ordered delivery

Sign a classical key change once and deliver it in order on each network where you use the account ([Specification §7.4](spec/spec-part-03.md#74-key-replacement-and-deferred-delivery)). See the [primitive catalogue](primitives.md#summary).

### Which messages bind `chainId` and which do not

Signatures of key types `1`–`3` and post-quantum keys use an EIP-191 `0x00` envelope bound to the account address, while `SECP256K1_EIP712` (`kind = 4`) keys sign flat readable EIP-712 (`0x19 0x01`) structs under the account's chainless domain, with distinct typehashes per operation family and role. Operations that move funds or sign messages bind `chainId` and a mandatory non-zero expiry; operations that define or update authority omit both so they stay valid on every network, including networks added later ([Specification §5.7](spec/spec-part-02.md#57-signature-domains)).

| Operation family | Binds `chainId` | Mandatory expiry | Ordering mechanism |
|---|---|---|---|
| Native classical spend | Yes | Yes | 40-bit `nonce` per network |
| ERC-4337 user operation | Via `userOpHash` | Yes | EntryPoint v0.7 nonce |
| ERC-1271 message signature | Yes | Yes | None (no on-chain nonce trace) |
| Built-in post-quantum spend | Yes | Yes | 40-bit `nonce` per network + `pqRoot` |
| Creation proofs (`BIRTH`, `BIRTHPQ`) | No | No | Runs once per copy (`STATE_SLOT == 0`) |
| Classical configuration change (`REPLACE`, `ADD`, `REMOVE`, `INIT_RESERVE`, `SET_MODULE`) | No | No | 16-bit change counter (`updateNonce`); `SET_MODULE` also advances `moduleEpoch` |
| Post-quantum certificate (and new-key proofs) | No | No | Chained `oldPqRoot` → `newPqRoot`, 32-bit `pqEpoch` |
| Post-quantum migration (MIGRA) | No | No | Current `pqRoot`, irreversible `MODE_PQ` |
| Post-quantum module change (`pqSetModule`) | No | No | Current `pqRoot` + 32-bit `moduleEpoch` |
| Core upgrade (`UPGRADE`) | No | Yes | Strictly increasing 32-bit upgrade epoch |

For wallet signers using the EIP-712 envelope, the domain separator uses name `"Glaux"`, version `"1"`, and the account address as `verifyingContract`, with no `chainId` ([Specification §5.2](spec/spec-part-02.md#52-key-types)). Each signer signs a readable struct for its role. Creation and configuration structs (`GlauxBirth`, `GlauxConfig`, `GlauxConfigVote`, `GlauxModuleConfigVote`, `GlauxReserveConfigVote`) carry no `chainId`, so a wallet signs a configuration change once for every network. `GlauxSpendVote` and `GlauxMessageVote` carry `chainId` as a struct field, and `GlauxUserOpVote` binds it through `userOpHash` ([client guidance](client-guidance.md#readable-typed-data-for-key-type-4)). Compatibility of specific software and hardware wallets with a chainless EIP-712 domain is not yet verified ([Keys and signatures](keys-and-signatures.md)).

### Ordered lazy delivery of classical changes

A classical configuration change (`REPLACE`, `ADD`, `REMOVE`, or conservative `INIT_RESERVE` while fewer than two fingerprints exist) is signed by two current classical keys plus a possession proof from any incoming key, with no `chainId` and no expiry, incrementing `updateNonce` by `1` on each accepted block ([Specification §7.4](spec/spec-part-03.md#74-key-replacement-and-deferred-delivery)). A classical module change (`OP_SET_MODULE = 5`) follows the same ordering but is accepted only through standalone `config`; `updateAndSpend` rejects it with `BadEncoding`.

The contracts support both immediate and deferred delivery: clients can submit signed changes immediately across active networks via `config` to shorten stale-key exposure, or defer delivery until the next spend with `updateAndSpend` (`1` to `255` ordered classical blocks plus a trailing spend in one atomic transaction). Delivery is permissionless, and submitters cannot alter calls or reorder changes because the contract accepts only `updateNonce + 1`.

### Post-quantum certificates, MIGRA, and transport reconstruction

Post-quantum certificates and MIGRA follow the same sign-once model without `chainId` or expiry, with a monotonic 32-bit `pqEpoch` preventing replay ([Specification §6.3](spec/spec-part-02.md#63-deferred-post-quantum-certificate), [post-quantum design](post-quantum.md#certificates-and-conservative-additions)).

glaux separates the signed authorization from the transport opening:

- **After classical changes.** `REPLACE`, `ADD`, and `REMOVE` leave `pqRoot` untouched, and MIGRA (plus up to four bundled certificates) opens only `PqOpening`, so intervening classical rotations do not invalidate MIGRA.
- **Interleaved standalone certificates and classical changes.** A client rebuilds `HashOpening` (for a standalone `pqCert` in classical mode) or `CurveOpening` / `oldPqRoot` / `oldSalt` (for a classical block after a certificate) from the target copy's current state without re-signing.
- **Conservative reserve additions (`INIT_RESERVE`).** Any pending `INIT_RESERVE` block signed while `m < 2` advances both `updateNonce` and `pqRoot` and must be delivered in order before any certificate or MIGRA built on the resulting root.

Two distinct current reserve keys sign a core upgrade without `chainId`; each copy checks its full PQ root, expiry, epoch, and local destination code before activation ([Specification §8](spec/spec-part-03.md#8-code-upgrades)).

### Multi-network scenarios

These concrete scenarios illustrate how multi-chain delivery works in practice, with each scenario's limits stated next to it:

- **Replacing a lost phone.** A person creates an account with a phone passkey, a second-device key, and a FIDO2 security key, plus post-quantum fingerprints on devices that support SLH-DSA. If the phone is lost, the two remaining keys sign one replacement for every network; each lagging network catches up inside the next spend there. *Limits:* compatibility of specific devices is not yet verified; old keys remain valid on lagging networks until delivery; post-quantum protection depends on the chosen hardware and on MIGRA.
- **Hardware-wallet multisig on every network.** A user combines two hardware wallets and a passkey—or three hardware wallets—using the chainless EIP-712 envelope, getting the same address everywhere without per-network deployment by an owner. *Limits:* most hardware wallets cannot hold SLH-DSA keys today (reduced post-quantum protection); wallet compatibility with a chainless EIP-712 domain is not yet verified.
- **Organisation retiring a device.** An organisation keeps three or four equal keys on separate devices. When one device is retired, two current keys replace it once for every network and can combine the change with a payment batch in one transaction. *Limits:* the analysed threat model assumes one holder controlling all keys, so keys held by different people or supplied by others are outside the analysed model and signature independence for correlated or third-party keys remains open work ([Threat model](threat-model.md)); no roles, spending limits, or waiting periods exist in the core.
- **Emergency post-quantum migration.** A long-term holder with three or more registered fingerprints (tolerating one lost post-quantum key) signs MIGRA once with two post-quantum keys; anyone can deliver it to every network, even where the holder has no gas, switching each copy to post-quantum-only authority at the same address. *Limits:* MIGRA is a race on each network with no automatic alarm; formal post-quantum proofs are deferred; MIGRA network qualification remains open.

For alternatives and their recovery requirements, see the [untouched-network comparison](comparison.md#common-untouched-network-recovery-scenario) and the reproduced local Anvil fixtures in [`e8-comparative-fixtures.md`](e8-comparative-fixtures.md).

## Lagging networks and their risks

Each network holds independent local state. glaux has no cross-network consensus, no Ethereum L1 registry, and no remote freeze ([Specification §10.4](spec/spec-part-04.md#104-limits-and-qualification-gates)). Integrators, relayer operators, and users must account for six multi-chain risks:

### Stale keys remain valid until delivery

Until a signed change lands on a lagging network, the previous configuration stays authoritative there. One stolen replaced key still cannot act alone (threshold 2 applies everywhere), but two compromised keys still valid on an outdated copy can spend or submit a conflicting change before the legitimate update arrives. Clients should deliver pending changes in order and warn before erasing a device that is still one of two usable keys on a lagging copy ([Client guidance](client-guidance.md)).

### Equivocation forks networks

Signing two different classical changes for the same `updateNonce`, two certificates or MIGRA messages from the same `pqRoot`, or two `pqSetModule` messages for the same `(pqRoot, moduleEpoch)` creates conflicting valid authorizations with no implicit merge. Clients must journal every planned change before signing and refuse conflicts ([Client guidance](client-guidance.md#1-journal-before-signing-and-prevent-equivocation)).

### Post-quantum migration race and undelivered certificates

MIGRA disables classical signatures only on the networks where it has been delivered; there is no automatic alarm, and an undelivered certificate exists only off chain (see [post-quantum design](post-quantum.md#declared-risks-operational-limits-and-deferred-proofs) for standalone certificate races and single-fingerprint traps). The opt-in [same-address EOA migration](eip7851-migration.md) for draft EIP-7851/EIP-8151 cannot be relayed like MIGRA: each chain needs its own EOA-signed migration transaction, and the `secp256k1` key retains control on every unmigrated chain.

### Lost public artifacts or pruned chain history

Reaching a new network later requires the creation data (`BirthSegment`) and the ordered signed changes. If local copies are lost and no RPC node retains historical logs and transaction calldata from any network where those operations ran, future networks can become unreachable; authorizations never published on any network cannot be reconstructed from chain data without the creation artifacts or off-chain copies ([Specification §7.9](spec/spec-part-03.md#79-recovery)).

### Networks sharing a `chainId`

Spend, ERC-4337, and ERC-1271 signatures bind `chainId`, not a single physical network; replay isolation is not guaranteed between two networks or forks that reuse the same `chainId` ([Specification §10.2](spec/spec-part-04.md#102-guarantees)).

### Counter ceilings, submitters, and hostile RPCs

Counters refuse overflow before incrementing: each copy accepts up to `2^40 - 1` spends, `65,535` classical configuration changes, and `2^32 - 1` post-quantum epochs and module epochs ([Specification §5.4](spec/spec-part-02.md#54-state-word)). Because the account has no externally owned key, a submitter must send each transaction on the target network (gas is paid on that network via EntryPoint deposit, paymaster, or a batch refund). Relayers and bundlers can censor or delay within `validUntil`, and a hostile RPC can lie about state; read nonces and confirm creation from an independent endpoint ([Client guidance](client-guidance.md)).

## Recovery from chain data

Given the account address or its creation data (`BirthSegment`), a client can reconstruct published changes from account events and transaction calldata without the original wallet app or a project server ([Specification §7.9](spec/spec-part-03.md#79-recovery)). Built-in recovery always requires two keys of the same group; see the recovery table in [client guidance](client-guidance.md#keys-left-and-what-can-be-recovered). `@glaux-eth/sdk` ships recovery descriptors, pinned-block chain reconstruction, and authenticated discovery ([TypeScript SDK](sdk.md#recovery)); full end-user recovery automation remains on the [roadmap](milestones.md).

### Reconstructing configuration and history from events and calldata

Every state transition leaves an on-chain trail ([Specification §7.10](spec/spec-part-03.md#710-errors-and-events)):

- **Creation data (`BirthSegment`).** A hybrid `initialize` emits `Configured` plus one `Discover(bytes32 indexed slotHash)` per classical slot (a native `n = 0` `initialize` emits `Configured` and `Migrated` with no `Discover`). The full `BirthSegment` sits in that transaction's calldata (or ERC-4337 `initCode`/`signature`) and can open the account on new networks without new signatures.
- **Signed configuration changes.** Each classical change emits `KeyChanged` (plus `Discover(subject)` for `REPLACE` and `ADD`; `OP_SET_MODULE` emits `ModuleChanged` then `KeyChanged` and no `Discover`), and each reserve change emits `PqChanged`.
- **Locating an account by key (`Discover`).** A holder who still controls a classical key can query `eth_getLogs` with topics `[TOPIC_DISCOVER, slotHash]` on each network. Any contract can emit a spoofed `Discover`, and an installed module (`moduleEpoch > 0`, including one installed through `OP_SET_MODULE` while `MODE_PQ` is clear) can emit any log from a genuine account address. A client therefore fixes one block `B` and accepts an emitter only if, at `B`, `eth_getCode(emitter)` equals the canonical 52-byte clone runtime, `state()` has `ANCHORED` set and both `MODE_PQ` and `UPGRADED` clear, and the slot hash holds a seat in the active configuration rebuilt from signed birth and update calldata ([client guidance](client-guidance.md#12-verify-discover-candidates-before-trusting-them)). Signed change blocks sit in transaction calldata so a client can extract them and rebuild transport openings for lagging networks.

### Permissionless configuration publication (`publishConfig`)

Any caller can call `publishConfig(HashOpening)` on an initialized hybrid copy to emit `Configured` at most once per `(updateNonce, pqEpoch)` state (`Duplicate` on repeat; always send standalone, never batched — see [client guidance](client-guidance.md#9-send-publishconfig-on-its-own)). Because a `publishConfig` call at creation state emits the same event fields as `initialize`, extract `BirthSegment` from the actual initialization transaction.

### Rebuilding post-quantum state after MIGRA

After a certificate is applied inside MIGRA or in `MODE_PQ` (and always on a native `n = 0` copy), `publishConfig` reverts with `BadConfig`. To recover the current post-quantum reserve without a server ([Specification §7.9](spec/spec-part-03.md#79-recovery)):

1. Fix a block `B` on the chosen network and read the full 256-bit `pqRoot()` at block `B`.
2. Start from the initial `Configured` event emitted by `initialize` and apply every `PqChanged` event emitted by the account up to block `B` in chain order, taking vectors from signed birth, certificate, and MIGRA calldata rather than trusting module-emitted logs alone.
3. Recompute the post-quantum root from the resulting `pqEpoch` and `keyIds[4]` and verify exact equality with `pqRoot()` at block `B`.

### Limits of chain-based recovery

Chain-based recovery requires readable chain history: RPC endpoints that prune logs or historical transactions can make events and calldata unavailable, and unpublished off-chain authorizations cannot be rebuilt from chain data without saved creation or backup artifacts. Keep `BirthSegment`, signed change blocks, and undelivered certificates in durable storage outside the signing devices ([Client guidance](client-guidance.md#5-store-public-artifacts-outside-the-signing-devices)).

## Network qualification and exclusions

For the self-service workflow, see [Add an EVM chain](add-a-chain.md).

The six immutable core contracts are network independent and their constructors do not read the chain ID ([Specification §5.1](spec/spec-part-02.md#51-components-and-addresses)). The opt-in `GlauxArbitrumL1StateRootOracle` intentionally checks `block.chainid` against ArbSys during construction. Account creation is planned on **Ethereum, Base, and Arbitrum**; the final set of supported networks depends on deployment and support.

The [live Tier 1 testnets](#live-tier-1-testnets-v060-pre-canonical-candidate-canonical-false) passed deployment checks for the frozen core. Full release qualification, including per-network recovery and delivery tests, live bundler acceptance, and real-device tests, remains open. See the [milestones](milestones.md). The [2026-12-10 deployment records](evidence.md#public-testnet-candidate-deployment-canonical-false) cover the earlier `v0.4.0` core.

### Requirements to qualify a network

Before a network is declared qualified and canonical contracts are published there, the project verifies each requirement per network and per release ([Specification §4.4](spec/spec-part-01.md#44-network-and-release-qualification)):

1. **Canonical deployment and code permanence.** The deterministic deployment proxy (`0x4e59b44847b379578588920cA78FbF26c0B4956C`) must be present with expected bytecode, all six canonical contracts must deploy to their expected addresses with matching code hashes, and the network's rules must preserve canonical code and dependencies.
2. **EVM compatibility and gas-guard qualification.** The network must support the compiled EVM semantics (`evm_version = "prague"`) and satisfy the per-call gas-minimum overhead bound so every call in a signed batch receives at least its signed minimum call gas.
3. **P-256 verification path.** glaux verifies P-256 and WebAuthn signatures using the network P-256 precompile at `0x100` (EIP-7951 [[20]](#sources) on Ethereum, RIP-7212 on rollups), falling back to `P256Verifier` unless a two-vector probe confirms `0x100` is present ([Specification §5.2](spec/spec-part-02.md#52-key-types)). Live checks found `0x100` active on Ethereum, Base, Optimism, and Arbitrum, pending formal per-network qualification.
   - *Precompile trust limit:* the probe runs only after a rejection, so a network whose `0x100` precompile falsely returns success on the first call would accept any P-256 signature.
   - *Networks without `0x100`.* Qualify the `P256Verifier` path separately for P-256 and passkey signers; see the [measurement method](comparison.md#measurement-method).
4. **Fee profile and end-to-end tests.** Test cross-network delivery on the release build and account for execution, rollup data fees, and operator fees on the receiving network; see the [cost comparison](comparison.md#cost-comparison).
5. **Chain ID isolation and ERC-4337 bundlers.** Any shared `chainId` risk must be declared, and run-time ERC-4337 bundler acceptance of P-256 validation through `0x100` must be verified per network; the native path is unaffected ([Milestones](milestones.md)).

### Unmet requirements and unqualified networks

A network that lacks the deterministic deployment proxy, cannot preserve canonical contract code, fails EVM or gas-guard checks, or has an unverified P-256 precompile cannot operate glaux accounts until those dependencies are published and qualified there ([Specification §10.4](spec/spec-part-04.md#104-limits-and-qualification-gates)).

The absence of canonical contracts on an unqualified network does not by itself prove that funds sent to the deterministic address there are permanently lost: if the canonical dependencies are later published and qualified on that network, the account becomes operable at that address. Even so, clients must show receiving addresses only on qualified networks and warn users before sending funds on unqualified networks ([Client guidance](client-guidance.md)).

## Sources

Public references cited above for prior art, standards, and third-party comparisons:

1. Safe proxy factory (`SafeProxyFactory.sol`) — https://raw.githubusercontent.com/safe-global/safe-smart-account/main/contracts/proxies/SafeProxyFactory.sol (accessed 2026-11-13)
2. Coinbase Smart Wallet factory (`CoinbaseSmartWalletFactory.sol`) — https://raw.githubusercontent.com/coinbase/smart-wallet/main/src/CoinbaseSmartWalletFactory.sol (accessed 2026-11-13)
3. EIP-8130, Keystore Accounts — https://eips.ethereum.org/EIPS/eip-8130 (accessed 2026-11-24)
4. ERC-7562, Account Abstraction Validation Scope Rules — https://eips.ethereum.org/EIPS/eip-7562 (accessed 2026-11-24)
5. Sequence, Light State Sync — https://sequence.xyz/blog/sequence-wallet-light-state-sync-full-merkle-wallets (accessed 2026-11-13)
6. Porto/Ithaca orchestrator (`Orchestrator.sol`) — https://raw.githubusercontent.com/ithacaxyz/account/v0.4.7/src/Orchestrator.sol (accessed 2026-11-13)
7. Porto repository (deprecation notice) — https://github.com/ithacaxyz/porto (accessed 2026-11-24)
8. Safe (`Safe.sol`, `execTransaction` and domain separator) — https://raw.githubusercontent.com/safe-global/safe-smart-account/main/contracts/Safe.sol (accessed 2026-11-24)
9. Safe Help Center, deploying a multi-chain Safe — https://help.safe.global/articles/9317165368 (accessed 2026-11-24)
10. Candide docs, chain abstraction with Safe Unified Account — https://docs.candide.dev/wallet/guides/chain-abstraction-overview.md (accessed 2026-11-24)
11. Coinbase Smart Wallet README — https://github.com/coinbase/smart-wallet (accessed 2026-11-24)
12. Coinbase Smart Wallet (`CoinbaseSmartWallet.sol`) — https://raw.githubusercontent.com/coinbase/smart-wallet/main/src/CoinbaseSmartWallet.sol (accessed 2026-11-24)
13. Sequence docs, ecosystem wallet configuration — https://docs.sequence.xyz/solutions/wallets/ecosystems/wallet-config.md (accessed 2026-11-24)
14. Code4rena Sequence contest repository — https://github.com/code-423n4/2025-10-sequence (accessed 2026-11-24)
15. `sequence.js` default state provider (`wallet.ts`) — https://github.com/0xsequence/sequence.js/blob/master/packages/wallet/core/src/wallet.ts (accessed 2026-11-24)
16. `sequence.js` Key Machine state provider (`index.ts`) — https://github.com/0xsequence/sequence.js/blob/master/packages/wallet/core/src/state/sequence/index.ts (accessed 2026-11-24)
17. Sequence chained signatures (`SequenceChainedSig.sol`) — https://raw.githubusercontent.com/0xsequence/wallet-contracts/master/contracts/modules/commons/submodules/auth/SequenceChainedSig.sol (accessed 2026-11-13)
18. `coinbase-smart-wallet-rescue` — https://registry.npmjs.org/coinbase-smart-wallet-rescue (accessed 2026-11-13)
19. ERC-8403, Account Authority Lifecycle — https://ethereum-magicians.org/t/erc-8403-account-authority-lifecycle/29570 (accessed 2026-11-13)
20. EIP-7951, Precompile for secp256r1 Curve Support — https://eips.ethereum.org/EIPS/eip-7951 (accessed 2026-11-13)
