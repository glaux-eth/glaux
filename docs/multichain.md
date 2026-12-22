# Multi-chain operation

A glaux account has the same address on every EVM network, including networks added in the future, with no central registry on Ethereum L1, no bridge, and no project server ([Specification §1.3](spec/spec-part-01.md#13-non-goals), [§5.1](spec/spec-part-02.md#51-components-and-addresses), [§5.3](spec/spec-part-02.md#53-configuration-commitment)). Configuration changes, post-quantum certificates, and the post-quantum migration (MIGRA) are chain-agnostic messages: the holder signs them once and anyone can deliver them immediately or lazily to each network in order ([Specification §5.7](spec/spec-part-02.md#57-signature-domains), [§6.3](spec/spec-part-02.md#63-deferred-post-quantum-certificate), [§6.4](spec/spec-part-02.md#64-migra), [§7.4](spec/spec-part-03.md#74-key-replacement-and-deferred-delivery)). Given the account address or its creation data (`BirthSegment`), any client can recover the account state and published history from chain data, as long as an RPC endpoint still serves the historical logs and calldata, without an app's private history or a project backend ([Specification §7.9](spec/spec-part-03.md#79-recovery); see [recovery walkthrough](recovery-walkthrough.md)).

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

From the repository root (with the Python testnet dependencies and Foundry installed), set `CHAIN_ID` and `RPC_URL` for one of the testnets, `ADDRESS` to a contract address above, and `TX` to a deployment hash above. Compare the output of `cast keccak` with that role's `verified_codehashes` entry in the chain record.

```bash
python3 -m scripts.testnet.deploy_dag --manifest deploy/glaux-k1-testnet-candidate.json --chain-id "$CHAIN_ID" --validate-record "deploy/chains/$CHAIN_ID.json"
python3 -m scripts.testnet.qualify_network --networks op-sepolia --manifest deploy/glaux-k1-testnet-candidate.json
cast code "$ADDRESS" --rpc-url "$RPC_URL" | cast keccak
cast receipt "$TX" --rpc-url "$RPC_URL" contractAddress status
```

A software-signer recovery proof across Ethereum Sepolia and Arbitrum Sepolia ([Issue #46](proofs/issue-46/README.md)), read-only four-Sepolia bundler and ERC-6492 probes ([Issue #47](proofs/issue-47/live-v060-matrix.md)), and the `@glaux-eth/sdk` `0.12.0` npm `alpha` release (2026-12-21) are published. Live cost benchmarks, funded bundler submission and inclusion, physical-device qualification, and `latest` dist-tag promotion remain on the [`v0.12.0` roadmap](milestones.md#v0120-testnet-milestone).

## Address derivation

The initial configuration determines the account address on each eligible network ([Specification §5.1](spec/spec-part-02.md#51-components-and-addresses), [§5.3](spec/spec-part-02.md#53-configuration-commitment)). See the [primitive catalogue](primitives.md#summary).

### Shared contracts and deterministic deployment

In the canonical deployment design, every shared component of glaux is deployed through the deterministic deployment proxy (`0x4e59b44847b379578588920cA78FbF26c0B4956C`) with fixed published salts ([Specification §5.1](spec/spec-part-02.md#51-components-and-addresses)) (canonical salts and manifests remain unpublished). No constructor reads `chainId`, block number, balance, or `msg.sender` ([Specification §5.1](spec/spec-part-02.md#51-components-and-addresses)).

The six shared contracts are published per network in dependency order ([Specification §5.1](spec/spec-part-02.md#51-components-and-addresses)):

1. `GlauxSlhVerifier` (Pure SLH-DSA-SHA2-128s verifier) and `P256SoftVerifier` (software P-256 verifier).
2. `GlauxChecks` (pure verification contract of the immutable core, referencing `P256SoftVerifier` and `GlauxSlhVerifier`, and checking their deployed code hashes against `P256_SOFT_HASH` and `SLH_VERIFIER_HASH`).
3. `GlauxCold` (cold operation bodies of the immutable core, checking the deployed code hashes of `P256SoftVerifier` and `GlauxChecks`).
4. `GlauxAccount` (immutable account implementation, checking the deployed code hashes of `P256SoftVerifier`, `GlauxCold`, and `GlauxChecks`).
5. `GlauxEntry` (stateless entry contract that creates an account inside its first operation, serves as the ERC-4337 factory, and is designed to serve as the factory that ERC-6492 verifiers call).

The constructors of `GlauxChecks`, `GlauxCold`, and `GlauxAccount` inspect `EXTCODEHASH` (including `P256_SOFT_HASH` for the software P-256 verifier and `SLH_VERIFIER_HASH` for `GlauxSlhVerifier`) only to accept or revert; the read value never enters the runtime bytecode, immutables, or clone init hash ([Specification §5.1](spec/spec-part-02.md#51-components-and-addresses)). Anyone can deploy these six contracts on a new EVM network from the published release manifest and obtain the exact same addresses, with no administrator, no owner, and no permission from the project ([Specification §5.1](spec/spec-part-02.md#51-components-and-addresses)).

Deployed bytecode must be reproducible from source alone (`solc 0.8.28`, optimizer enabled with 10,000 runs, metadata hash disabled, `evm_version = "prague"`, legacy pipeline; `solc 0.8.21` for the vendored software P-256 verifier). A code-hash lock in CI fails the build whenever bytecode changes without updating the lock ([Specification §5.1](spec/spec-part-02.md#51-components-and-addresses)).

### Account clone and configuration commitment

Each user account is a 52-byte EIP-1167 minimal proxy clone of `GlauxAccount`, deployed via the deterministic deployment proxy with `CREATE2` salt equal to its initial configuration commitment `c` ([Specification §5.1](spec/spec-part-02.md#51-components-and-addresses), [§5.3](spec/spec-part-02.md#53-configuration-commitment)):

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

Key properties of this derivation:

- **Any supported hybrid key mix.** `n` is 3 or 4, and each slot holds one of four closed classical key types: raw P-256, WebAuthn P-256, raw secp256k1, or secp256k1 with an EIP-712 envelope ([Specification §5.2](spec/spec-part-02.md#52-key-types), [§5.3](spec/spec-part-02.md#53-configuration-commitment); see [Keys and signatures](keys-and-signatures.md)). Distinct tags (`0x10`, `0x11`, `0x12`, outside key types `1` to `4`) keep preimages separate ([Specification §5.3](spec/spec-part-02.md#53-configuration-commitment)).
- **Post-quantum ready from day one.** Up to four SLH-DSA-SHA2-128s fingerprints (FIPS 205) enter `pqRoot` and therefore the address at creation, allowing the user to migrate later with MIGRA without a server or an address change ([Specification §5.3](spec/spec-part-02.md#53-configuration-commitment), [§6.1](spec/spec-part-02.md#61-reserve-at-creation), [§6.4](spec/spec-part-02.md#64-migra)). On a hybrid account, until MIGRA takes effect on a network, spending uses classical signatures only, and whoever breaks those classical signatures first can spend; no proven quantum resistance is claimed ([Specification §6.1](spec/spec-part-02.md#61-reserve-at-creation), [§6.7](spec/spec-part-02.md#67-consequences-of-broken-curves), [§10.4](spec/spec-part-04.md#104-limits-and-qualification-gates); see [Post-quantum design](post-quantum.md)).
- **Zero creation salt.** Creation requires `salt = 0` ([Specification §5.3](spec/spec-part-02.md#53-configuration-commitment), [§5.8](spec/spec-part-02.md#58-atomic-creation-with-full-proofs)). With a fixed deployment, the ordered classical slots and reserve fingerprints determine the hybrid address. Native birth uses the reserve fingerprints and initial module triple ([Specification §5.3](spec/spec-part-02.md#53-configuration-commitment)).
- **Payer independence.** Who sends the creation transaction (a relayer, a bundler, or another account of the user) and how gas is paid—from the account's native balance through the ERC-4337 EntryPoint, by a paymaster, or fronted by a native sender—do not enter the address recipe ([Specification §5.8](spec/spec-part-02.md#58-atomic-creation-with-full-proofs), [Specification §7.1](spec/spec-part-03.md#71-native-spending), [Specification §7.2](spec/spec-part-03.md#72-erc-4337-spending)).

**Native PQ birth (`n = 0`).** The commitment is `keccak256(0x10 || uint8(0) || initialModule || initialModuleCodeHash || initPolicyHash || X)`. Constructor-baked ERC-20 rules can make `initialModuleCodeHash` chain-specific when the token addresses differ. A change to any of the three module fields changes the CREATE2 address. To keep identical addresses across networks, use the same reserve and zero all three fields at birth. Install the network-specific modules afterward with `SEL_PQ_MODULE`.

### Receiving before creation and reusing creation data

An account can receive native currency and tokens at its deterministic address before any copy is deployed on a network ([Specification §5.9](spec/spec-part-02.md#59-receiving-assets)). On empty calldata, the 52-byte clone returns immediately without delegating to `GlauxAccount`, so `transfer()` and `send()` with a 2,300-gas stipend succeed ([Specification §5.9](spec/spec-part-02.md#59-receiving-assets)). Once deployed, the account also answers ERC-721 and ERC-1155 receive hooks without writing storage and provides an empty `pure` ERC-777 `tokensReceived` hook without registering in ERC-1820 ([Specification §5.9](spec/spec-part-02.md#59-receiving-assets)).

Account creation runs atomically inside the first outgoing transaction through `GlauxEntry`, which deploys the clone if missing, calls `initialize` with the full `BirthSegment` (the creation opening, one creation proof per classical slot, and one creation proof per non-zero fingerprint), and forwards the first operation in a single call ([Specification §5.8](spec/spec-part-02.md#58-atomic-creation-with-full-proofs)). Creation proofs carry no `chainId` and no expiry. Once the account is created on one network, the same `BirthSegment` can be read from that transaction and delivered on another network years later with no new signatures, even after the original keys have been replaced ([Specification §5.7](spec/spec-part-02.md#57-signature-domains), [§5.8](spec/spec-part-02.md#58-atomic-creation-with-full-proofs), [§7.9](spec/spec-part-03.md#79-recovery)).

Declared limits on address derivation and creation:

- **Permissionless creation gives no authority.** Anyone can deploy an uninitialized clone or deliver a valid signed creation, but `initialize` accepts only the exact configuration committed in the address and requires all creation proofs ([Specification §5.8](spec/spec-part-02.md#58-atomic-creation-with-full-proofs)).
- **Commitment binding strength.** Before a copy is initialized on a network, the binding is the 160-bit `CREATE2` address. After a hybrid `initialize` sets `ANCHORED` and `ROTATED`, classical openings are checked against 192 bits of `c` in the state word. A native `n = 0` `initialize` sets `ANCHORED | MODE_PQ` with `ROTATED` clear and `commitmentHigh == 0`, so no classical opening is accepted. In both models, `pqRoot` is always stored and checked in full (256 bits) so a collision of the truncated commitment cannot swap the post-quantum reserve ([Specification §5.3](spec/spec-part-02.md#53-configuration-commitment), [§5.4](spec/spec-part-02.md#54-state-word), [§10.4](spec/spec-part-04.md#104-limits-and-qualification-gates)).
- **Pre-creation funds risk.** Funds sent to the address before creation can become inaccessible if the creation proofs were never published on any network and can no longer be produced ([Specification §10.4](spec/spec-part-04.md#104-limits-and-qualification-gates)).
- **Implementation address.** Funds sent by mistake to `GlauxAccount` cannot be used by an account; no account can be initialized at the implementation address ([Specification §10.5](spec/spec-part-04.md#105-client-and-contract-obligations)).
- **Creation with post-quantum fingerprints.** Creating an account with post-quantum fingerprints uses the native transaction path through `GlauxEntry` only, because ERC-4337 public mempool validation rules (ERC-7562 [[4]](#sources)) do not admit its size and verification budget ([Specification §5.8](spec/spec-part-02.md#58-atomic-creation-with-full-proofs), [§7.2](spec/spec-part-03.md#72-erc-4337-spending)). Implemented since `v0.1.0`; formal cryptographic qualification remains pending.

## Signed-once changes and ordered delivery

Sign a classical key change once and deliver it in order on each network where you use the account ([Specification §7.4](spec/spec-part-03.md#74-key-replacement-and-deferred-delivery)). See the [primitive catalogue](primitives.md#summary).

### Which messages bind `chainId` and which do not

Signatures of key types `1`–`3` and post-quantum keys use an EIP-191 `0x00` envelope bound to the account address, while `SECP256K1_EIP712` (`kind = 4`) keys sign flat readable EIP-712 (`0x19 0x01`) structs under the account's chainless domain, with distinct typehashes per operation family and role ([Specification §5.2](spec/spec-part-02.md#52-key-types), [Specification §5.7](spec/spec-part-02.md#57-signature-domains)). Operations that move funds or sign messages bind `chainId` and a mandatory non-zero expiry; operations that define or update authority omit both so they stay valid on every network, including networks added later ([Specification §5.7](spec/spec-part-02.md#57-signature-domains)).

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

A classical configuration change (`REPLACE`, `ADD`, `REMOVE`, or conservative `INIT_RESERVE` while fewer than two fingerprints exist) is signed by two current classical keys plus a possession proof from any incoming key, with no `chainId` and no expiry ([Specification §5.7](spec/spec-part-02.md#57-signature-domains), [§7.4](spec/spec-part-03.md#74-key-replacement-and-deferred-delivery)). Each accepted change increments the 16-bit `updateNonce` by `1` ([Specification §5.4](spec/spec-part-02.md#54-state-word), [§7.4](spec/spec-part-03.md#74-key-replacement-and-deferred-delivery)). A classical module change (`OP_SET_MODULE = 5`, signed by two current classical keys while `MODE_PQ` is clear) follows the same ordering but is accepted only through standalone `config`; `updateAndSpend` rejects it with `BadEncoding`.

The contracts support both immediate and deferred delivery, leaving the choice to the wallet or client SDK: clients requiring faster revocation can submit signed changes immediately across active networks via `config`, directly or through a permissionless relayer, while lazy delivery defers submission until the next spend. On a network that is behind by `k` changes, the account does not need separate catch-up transactions before spending. The combined operation `updateAndSpend` applies `k` signed change blocks (`1` to `255` per transaction, subject to block gas limits) in strict `updateNonce` order and then executes the signed spend against the resulting configuration, atomically in one transaction (larger backlogs split across multiple `config` or `updateAndSpend` calls) ([Specification §5.6](spec/spec-part-02.md#56-compact-calldata-format), [§7.4](spec/spec-part-03.md#74-key-replacement-and-deferred-delivery)). If any block or call fails, the entire transaction reverts ([Specification §7.4](spec/spec-part-03.md#74-key-replacement-and-deferred-delivery)).

Because delivery is permissionless, anyone holding the signed changes—another account of the user, a relayer, or a helper—can submit each classical change via `config` without holding any private key, or submit ordered changes other than `OP_SET_MODULE` alongside a separately signed spend for that network via `updateAndSpend` ([Specification §7.4](spec/spec-part-03.md#74-key-replacement-and-deferred-delivery), [§10.1](spec/spec-part-04.md#101-assets-and-adversaries)). Submitters cannot alter calls or reorder changes: the contract accepts only `updateNonce + 1` ([Specification §7.4](spec/spec-part-03.md#74-key-replacement-and-deferred-delivery), [§10.1](spec/spec-part-04.md#101-assets-and-adversaries)).

### Post-quantum certificates, MIGRA, and transport reconstruction

Post-quantum changes follow the same sign-once model without `chainId` or expiry ([Specification §5.7](spec/spec-part-02.md#57-signature-domains), [§6.3](spec/spec-part-02.md#63-deferred-post-quantum-certificate), [§6.4](spec/spec-part-02.md#64-migra)). Every reserve change increments a 32-bit `pqEpoch`, so `pqRoot` never repeats and an old certificate cannot be replayed even if the reserve returns to an earlier set of fingerprints ([Specification §5.4](spec/spec-part-02.md#54-state-word), [§6.2](spec/spec-part-02.md#62-reserve-vector-and-epoch)).

Certificates can be signed once, stored outside the signing devices, and delivered through `pqCert` whenever needed, before or after MIGRA. A holder who also authorizes migration can bundle up to four pending certificates in order at the head of MIGRA ([Specification §5.6](spec/spec-part-02.md#56-compact-calldata-format), [§6.3](spec/spec-part-02.md#63-deferred-post-quantum-certificate)).

glaux separates the signed authorization from the transport opening ([Specification §6.3](spec/spec-part-02.md#63-deferred-post-quantum-certificate)):

- **After classical changes.** `REPLACE`, `ADD`, and `REMOVE` leave `pqRoot` untouched ([Specification §6.2](spec/spec-part-02.md#62-reserve-vector-and-epoch), [§7.4](spec/spec-part-03.md#74-key-replacement-and-deferred-delivery)). MIGRA, certificates bundled with MIGRA, and certificates delivered after MIGRA carry only a `PqOpening` checked against `pqRoot` ([Specification §6.3](spec/spec-part-02.md#63-deferred-post-quantum-certificate), [§6.4](spec/spec-part-02.md#64-migra)). Classical key rotations delivered in the meantime do not invalidate MIGRA ([Specification §6.4](spec/spec-part-02.md#64-migra), [§6.7](spec/spec-part-02.md#67-consequences-of-broken-curves)).
- **Interleaved standalone certificates and classical changes.** When delivering a standalone certificate on a copy still in classical mode after classical changes, the client rebuilds `HashOpening` with the copy's current slot hashes and salt while keeping `oldPqRoot`, `newPqRoot`, and all signatures intact ([Specification §6.3](spec/spec-part-02.md#63-deferred-post-quantum-certificate)). Likewise, when delivering a `REPLACE`, `ADD`, or `REMOVE` after a certificate changed `pqRoot`, the client rebuilds `CurveOpening` and the `pqRoot` field with the copy's current reserve, without new signatures ([Specification §6.3](spec/spec-part-02.md#63-deferred-post-quantum-certificate)).
- **Conservative reserve additions (`INIT_RESERVE`).** While an account has fewer than two fingerprints, two classical keys can add fingerprints into empty positions using `INIT_RESERVE` (with an SLH-DSA possession proof for each added fingerprint) ([Specification §6.2](spec/spec-part-02.md#62-reserve-vector-and-epoch), [§7.4](spec/spec-part-03.md#74-key-replacement-and-deferred-delivery)). Because `INIT_RESERVE` advances both `updateNonce` and `pqRoot`, any pending `INIT_RESERVE` blocks must be delivered in order on a lagging network before a certificate or MIGRA signed over the resulting root can apply there ([Specification §7.5](spec/spec-part-03.md#75-device-replacement)).

Two distinct current reserve keys sign a core upgrade without `chainId`. Each copy checks its full PQ root, expiry, epoch, and local destination code before activation. [Specification §8](spec/spec-part-03.md#8-code-upgrades)

### Multi-network scenarios

These concrete scenarios illustrate how multi-chain delivery works in practice, with each scenario's limits stated next to it:

- **Replacing a lost phone.** A person creates an account with a phone passkey, a second-device key, and a FIDO2 security key, plus post-quantum fingerprints on devices that support SLH-DSA. If the phone is lost, the two remaining keys sign one replacement for every network; each lagging network catches up inside the next spend there. *Limits:* compatibility of specific devices is not yet verified; old keys remain valid on lagging networks until delivery; post-quantum protection depends on the chosen hardware and on MIGRA.
- **Hardware-wallet multisig on every network.** A user combines two hardware wallets and a passkey—or three hardware wallets—using the chainless EIP-712 envelope, getting the same address everywhere without per-network deployment by an owner. *Limits:* most hardware wallets cannot hold SLH-DSA keys today (reduced post-quantum protection); wallet compatibility with a chainless EIP-712 domain is not yet verified.
- **Organisation retiring a device.** An organisation keeps three or four equal keys on separate devices. When one device is retired, two current keys replace it once for every network and can combine the change with a payment batch in one transaction. *Limits:* the analysed threat model assumes one holder controlling all keys, so keys held by different people or supplied by others are outside the analysed model and signature independence for correlated or third-party keys remains open work ([Threat model](threat-model.md)); no roles, spending limits, or waiting periods exist in the core.
- **Emergency post-quantum migration.** A long-term holder with three or more registered fingerprints (tolerating one lost post-quantum key) signs MIGRA once with two post-quantum keys; anyone can deliver it to every network, even where the holder has no gas, switching each copy to post-quantum-only authority at the same address. *Limits:* MIGRA is a race on each network with no automatic alarm; formal post-quantum proofs are deferred; MIGRA network qualification remains open.

For alternatives and their recovery requirements, see the [untouched-network comparison](comparison.md#common-untouched-network-recovery-scenario) and the reproduced local Anvil fixtures in [`e8-comparative-fixtures.md`](e8-comparative-fixtures.md).

## Lagging networks and their risks

Each network holds independent local state. glaux has no cross-network consensus, no Ethereum L1 registry, and no remote freeze ([Specification §1.3](spec/spec-part-01.md#13-non-goals), [§7.5](spec/spec-part-03.md#75-device-replacement)). Integrators, relayer operators, and users must account for six multi-chain risks:

### Stale keys remain valid until delivery

Until a signed change lands on a lagging network, the previous configuration stays authoritative there ([Specification §10.4](spec/spec-part-04.md#104-limits-and-qualification-gates)).

- If only **one** replaced key was stolen, that key still cannot move funds or change keys on lagging networks, because the threshold of two applies to every copy ([Specification §10.1](spec/spec-part-04.md#101-assets-and-adversaries), [§10.4](spec/spec-part-04.md#104-limits-and-qualification-gates)).
- If **two** old keys were compromised—or if an attacker gains two keys that remain valid on an outdated copy—the attacker can spend funds or apply a conflicting change on that lagging network before the legitimate update arrives ([Specification §10.1](spec/spec-part-04.md#101-assets-and-adversaries), [§10.4](spec/spec-part-04.md#104-limits-and-qualification-gates)).

Clients should deliver pending changes in order before acting on a lagging network, and warn users before erasing a device whose key is still one of two usable keys on an outdated copy ([Client guidance](client-guidance.md); [Specification §10.5](spec/spec-part-04.md#105-client-and-contract-obligations)).

### Equivocation forks networks

Signing two different classical changes for the same `updateNonce`, two certificates from the same `pqRoot`, two MIGRA messages from the same `pqRoot`, or two `pqSetModule` messages for the same `(pqRoot, moduleEpoch)` creates conflicting valid authorizations ([Specification §10.4](spec/spec-part-04.md#104-limits-and-qualification-gates)). Whichever valid authorization lands first on a network takes effect there; there is no implicit merge between divergent branches ([Specification §7.5](spec/spec-part-03.md#75-device-replacement), [§10.4](spec/spec-part-04.md#104-limits-and-qualification-gates)).

Clients must record every planned change in a local journal before signing and refuse to sign conflicting changes for the same counter or root ([Client guidance](client-guidance.md); [Specification §10.5](spec/spec-part-04.md#105-client-and-contract-obligations)).

### Post-quantum migration race and undelivered certificates

MIGRA disables classical signatures only on the networks where it has been delivered ([Specification §6.4](spec/spec-part-02.md#64-migra)). If classical curves are broken, an attacker can still spend on lagging networks until MIGRA lands there; there is no automatic alarm ([Specification §6.4](spec/spec-part-02.md#64-migra), [§10.4](spec/spec-part-04.md#104-limits-and-qualification-gates)).

The opt-in [same-address EOA migration](eip7851-migration.md) for draft EIP-7851 and EIP-8151 cannot be relayed the way MIGRA can. Each chain needs its own migration transaction, signed with the EOA key and paid in that chain's gas, plus a canary spend bound to that `chainId`. On every chain where it has not run, the `secp256k1` key keeps full control of the same address.

While a copy is still in classical mode, a standalone post-quantum certificate opens the classical commitment, so an attacker holding two classical keys can delay it with `BadConfig` by front-running it with classical changes (at most `65,535 - updateNonce` times per copy); MIGRA with bundled certificates opens only `pqRoot` and is unaffected by classical key rotations ([Specification §6.4](spec/spec-part-02.md#64-migra), [§6.7](spec/spec-part-02.md#67-consequences-of-broken-curves), [§10.4](spec/spec-part-04.md#104-limits-and-qualification-gates)).

An undelivered post-quantum certificate exists only off chain: if it is lost and the old signing device is erased, a live fingerprint can be lost ([Specification §10.4](spec/spec-part-04.md#104-limits-and-qualification-gates)). In addition, if an account has only one fingerprint and that device is lost, adding a single new fingerprint via `INIT_RESERVE` produces a two-fingerprint reserve with only one usable key, permanently closing post-quantum authority on every network that receives that change ([Specification §7.5](spec/spec-part-03.md#75-device-replacement), [§10.4](spec/spec-part-04.md#104-limits-and-qualification-gates)).

### Lost public artifacts or pruned chain history

Reaching a new network later requires the creation data (`BirthSegment`) and the ordered signed changes ([Specification §7.9](spec/spec-part-03.md#79-recovery), [§10.4](spec/spec-part-04.md#104-limits-and-qualification-gates)). If local copies are lost and no RPC node retains historical logs and transaction calldata from any network where those operations ran, future networks can become unreachable for the account ([Specification §7.9](spec/spec-part-03.md#79-recovery), [§10.4](spec/spec-part-04.md#104-limits-and-qualification-gates)). Authorizations that were never published on any network cannot be reconstructed from chain data ([Specification §7.9](spec/spec-part-03.md#79-recovery), [§10.4](spec/spec-part-04.md#104-limits-and-qualification-gates)).

### Networks sharing a `chainId`

Spend, ERC-4337, and ERC-1271 signatures bind `chainId`, not a single physical network ([Specification §5.7](spec/spec-part-02.md#57-signature-domains)). Replay isolation is not guaranteed between two networks or forks that reuse the same `chainId` ([Specification §5.7](spec/spec-part-02.md#57-signature-domains), [§10.2](spec/spec-part-04.md#102-guarantees)).

### Counter ceilings, submitters, and hostile RPCs

Counters refuse overflow before incrementing: each account copy accepts up to `2^40 - 1` spends, `65,535` (`2^16 - 1`) classical configuration changes, and `2^32 - 1` post-quantum epochs and module epochs ([Specification §5.4](spec/spec-part-02.md#54-state-word)).

Because the account has no externally owned key, a submitter must send each transaction on the network where the account acts ([Specification §10.4](spec/spec-part-04.md#104-limits-and-qualification-gates)). The account can bear the gas cost in that network's native currency—using its deposit at the ERC-4337 EntryPoint (unless a paymaster covers the operation) or refunding a native sender through an ordinary call in the signed batch—with no cross-network gas payment ([Specification §7.1](spec/spec-part-03.md#71-native-spending), [Specification §7.2](spec/spec-part-03.md#72-erc-4337-spending)). Relayers and bundlers cannot forge signatures or reorder changes, but they can censor or delay transactions within their signed expiry ([Specification §10.1](spec/spec-part-04.md#101-assets-and-adversaries)). A hostile RPC can lie about state and nonces, though it cannot make the contract execute an unsigned operation; clients should read nonces and confirm creation from an independent endpoint ([Specification §10.1](spec/spec-part-04.md#101-assets-and-adversaries), [§10.5](spec/spec-part-04.md#105-client-and-contract-obligations)).

## Recovery from chain data

A client can reconstruct published changes from account events and transaction calldata ([Specification §7.9](spec/spec-part-03.md#79-recovery)). See the [primitive catalogue](primitives.md#summary).

With a single key, nothing can be recovered. Built-in recovery requires two keys of the same group. On a native `n = 0` account, only two current post-quantum reserve keys act (`pqSpend`, `pqCert`, `pqSetModule`, core upgrade), and there is no MIGRA step. On a hybrid account before MIGRA, any two valid classical keys out of three or four let the user replace lost classical keys using `REPLACE` and deliver the change to every other network, with gas required on each network where an operation is submitted ([Specification §7.9](spec/spec-part-03.md#79-recovery)), while without two classical keys only two keys of the post-quantum reserve can recover through MIGRA ([Specification §1.3](spec/spec-part-01.md#13-non-goals), [§6.2](spec/spec-part-02.md#62-reserve-vector-and-epoch), [§6.4](spec/spec-part-02.md#64-migra)–[§6.5](spec/spec-part-02.md#65-spending-after-migra)); see [keys left and what can be recovered](client-guidance.md#keys-left-and-what-can-be-recovered).

Recovery uses published chain history and does not require the original wallet app or a project server ([Specification §1.1](spec/spec-part-01.md#11-intent), [§7.9](spec/spec-part-03.md#79-recovery)). The alpha TypeScript client SDK `@glaux-eth/sdk`, introduced in `v0.4.0`, ships ([TypeScript SDK](sdk.md#recovery)) with recovery descriptors, chain reconstruction at a pinned block, and authenticated discovery; a recovery planner and full end-user recovery and replay automation remain on the roadmap ([milestones](milestones.md)).

### Reconstructing configuration and history from events and calldata

Every state transition leaves an on-chain trail ([Specification §7.9](spec/spec-part-03.md#79-recovery), [§7.10](spec/spec-part-03.md#710-errors-and-events)):

- **Creation data (`BirthSegment`).** A hybrid `initialize` emits `Configured(n, slotHashes, pqEpoch, keyIds, salt)` followed by one `Discover(bytes32 indexed slotHash)` per active slot on every network where the account is created. A native `n = 0` `initialize` emits `Configured(0, …)` followed by `Migrated` and no `Discover` ([Specification §5.8](spec/spec-part-02.md#58-atomic-creation-with-full-proofs), [§7.10](spec/spec-part-03.md#710-errors-and-events)). The full `BirthSegment` sits in the calldata of that creation transaction (or in the ERC-4337 `initCode` or `signature` suffix) and can be fetched with `eth_getLogs` and `eth_getTransactionByHash` to open the account on a new network without new signatures ([Specification §7.9](spec/spec-part-03.md#79-recovery)).
- **Signed configuration changes.** Each classical change emits `KeyChanged(updateNonce, op, index, subject, newSalt)`, followed by `Discover(subject)` for `REPLACE` and `ADD` only. A classical module change (`OP_SET_MODULE`) emits `ModuleChanged` followed by `KeyChanged` and no `Discover`. Each reserve change emits `PqChanged(pqEpoch, keyIds)` ([Specification §7.10](spec/spec-part-03.md#710-errors-and-events)).
- **Locating an account by key (`Discover`).** A holder who still controls a classical key can query `eth_getLogs` with topics `[TOPIC_DISCOVER, slotHash]` on each network. Any contract can emit a spoofed `Discover`, and an installed module (`moduleEpoch > 0`, including one installed through `OP_SET_MODULE` while `MODE_PQ` is clear) can emit any log from a genuine account address. A client therefore fixes one block `B` and accepts an emitter only if, at `B`, `eth_getCode(emitter)` equals the canonical 52-byte clone runtime, `state()` has `ANCHORED` set and `MODE_PQ` clear, and the slot hash holds a seat in the active configuration rebuilt from the signed birth and update calldata (with `Configured` and `KeyChanged` used only as locators) ([Specification §7.9](spec/spec-part-03.md#79-recovery), [client guidance](client-guidance.md#12-verify-discover-candidates-before-trusting-them)). The signed change blocks sit in the calldata of the transactions that emitted those events; a client extracts the immutable authorizations and rebuilds transport openings for any lagging network ([Specification §6.3](spec/spec-part-02.md#63-deferred-post-quantum-certificate), [§7.9](spec/spec-part-03.md#79-recovery)).

### Permissionless configuration publication (`publishConfig`)

Any caller can invoke `publishConfig(HashOpening)` on an initialized copy to publish the current classical configuration as a `Configured` event ([Specification §7.9](spec/spec-part-03.md#79-recovery)). The contract checks the opening against both the stored commitment and the full 256-bit `pqRoot`, writes only `PUBLISHED_SLOT`, and allows at most one publication per `(updateNonce, pqEpoch)` state on that copy (a second call for the same state reverts with `Duplicate`) ([Specification §5.4](spec/spec-part-02.md#54-state-word), [§5.5](spec/spec-part-02.md#55-write-invariants), [§7.9](spec/spec-part-03.md#79-recovery)). The `Configured` emitted by `initialize` does not mark `PUBLISHED_SLOT`, so a creation state can have at most two `Configured` events on a copy and every later state at most one ([Specification §7.9](spec/spec-part-03.md#79-recovery)).

Two operational rules apply to `publishConfig`:

- **Send `publishConfig` on its own.** Never batch it with value or other calls: a concurrent first publication of the same state makes the batch revert with `Duplicate` ([Specification §10.5](spec/spec-part-04.md#105-client-and-contract-obligations)).
- **Distinguish `initialize` from `publishConfig`.** A `publishConfig` call on the creation state emits the same event fields as `initialize`, so a client recovering `BirthSegment` for a new network must inspect the actual creation transaction ([Specification §10.4](spec/spec-part-04.md#104-limits-and-qualification-gates)).

### Rebuilding post-quantum state after MIGRA

After a certificate is applied inside MIGRA or while `MODE_PQ` is active, the classical commitment is no longer maintained and `publishConfig` reverts with `BadConfig` on that copy. A native `n = 0` account has no classical commitment (`commitmentHigh == 0`), so `publishConfig` always reverts there and the same procedure applies from birth ([Specification §5.4](spec/spec-part-02.md#54-state-word), [§7.9](spec/spec-part-03.md#79-recovery)).

To recover the current post-quantum reserve without a server ([Specification §7.9](spec/spec-part-03.md#79-recovery)):

1. Fix a block `B` on the chosen network and read the full 256-bit `pqRoot()` at block `B`.
2. Start from the initial `Configured` event emitted by `initialize` and apply every `PqChanged` event emitted by the account up to block `B` in chain order.
3. Recompute the post-quantum root from the resulting `pqEpoch` and `keyIds[4]` ([Specification §5.3](spec/spec-part-02.md#53-configuration-commitment)) and verify that it equals `pqRoot()` at block `B`. Reject any vector that does not match.

An installed module can emit `Configured` and `PqChanged` from the account address, so a client treats these events as locators and takes the reserve vector from the signed creation, certificate, and MIGRA calldata of the transactions that emitted them. The final `pqRoot()` comparison is what binds the result.

### Limits of chain-based recovery

Chain-based recovery requires readable chain history: RPC endpoints that prune logs or historical transactions can make events and calldata unavailable ([Specification §7.9](spec/spec-part-03.md#79-recovery), [§10.4](spec/spec-part-04.md#104-limits-and-qualification-gates)). Authorizations that were never published on any network cannot be rebuilt from chain data ([Specification §7.9](spec/spec-part-03.md#79-recovery), [§10.4](spec/spec-part-04.md#104-limits-and-qualification-gates)). Keep `BirthSegment`, signed change blocks, and undelivered certificates in durable storage outside the signing devices ([Client guidance](client-guidance.md)).

## Network qualification and exclusions

For the self-service workflow, see [Add an EVM chain](add-a-chain.md).

The six frozen core components are network independent and their constructors do not read the chain ID ([Specification §5.1](spec/spec-part-02.md#51-components-and-addresses)). The opt-in `GlauxArbitrumL1StateRootOracle` intentionally checks `block.chainid` against ArbSys during construction. Account creation is planned on **Ethereum, Base, and Arbitrum**; the final set of supported networks depends on deployment and support.

The [live Tier 1 testnets](#live-tier-1-testnets-v060-pre-canonical-candidate-canonical-false) passed deployment checks for the frozen core. Full release qualification, including per-network recovery and delivery tests, live bundler acceptance, and real-device tests, remains open. See the [milestones](milestones.md). The [2026-12-10 deployment records](evidence.md#public-testnet-candidate-deployment-canonical-false) cover the earlier `v0.4.0` core.

### Requirements to qualify a network

Before a network is declared qualified and canonical contracts are published there, the project verifies each requirement per network and per release ([Specification §3](spec/spec-part-01.md#3-assumptions), [§4.4](spec/spec-part-01.md#44-network-and-release-qualification), [§5.1](spec/spec-part-02.md#51-components-and-addresses), [§7.1](spec/spec-part-03.md#71-native-spending)):

1. **Canonical deployment and code permanence.** The deterministic deployment proxy (`0x4e59b44847b379578588920cA78FbF26c0B4956C`) must be present with expected bytecode, all six canonical contracts must deploy to their expected addresses with matching code hashes, and the network's rules must preserve canonical code and dependencies ([Specification §5.1](spec/spec-part-02.md#51-components-and-addresses)).
2. **EVM compatibility and gas-guard qualification.** The network must support the compiled EVM semantics (`evm_version = "prague"`) and satisfy the per-call gas-minimum overhead bound so every call in a signed batch receives at least its signed minimum call gas ([Specification §3](spec/spec-part-01.md#3-assumptions), [§4.4](spec/spec-part-01.md#44-network-and-release-qualification), [§7.1](spec/spec-part-03.md#71-native-spending)).
3. **P-256 verification path.** glaux verifies P-256 and WebAuthn signatures using the network P-256 precompile at `0x100` (EIP-7951 [[20]](#sources) on Ethereum, RIP-7212 on rollups), accepting a result only when it returns exactly 32 bytes equal to `1` ([Specification §5.2](spec/spec-part-02.md#52-key-types)). Otherwise, glaux probes `0x100` with a known valid vector and, only if `0x100` accepts it, with the same vector after flipping the lowest digest bit. `0x100` counts as present only if it accepts the first probe and refuses the second; in every other case `P256SoftVerifier` decides ([Specification §5.2](spec/spec-part-02.md#52-key-types)). Live checks found `0x100` active on Ethereum, Base, Optimism, and Arbitrum, pending formal per-network qualification.
   - *Precompile trust limit:* the probe runs only after a rejection, so a network whose `0x100` precompile falsely returns success on the first call would accept any P-256 signature ([Specification §10.1](spec/spec-part-04.md#101-assets-and-adversaries)).
   - *Networks without `0x100`.* Qualify the `P256SoftVerifier` path separately for P-256 and passkey signers ([Specification §5.2](spec/spec-part-02.md#52-key-types)). See the [measurement method](comparison.md#measurement-method).
4. **Fee profile and end-to-end tests.** Test cross-network delivery on the release build and account for execution, rollup data fees, and operator fees on the receiving network ([Specification §4.4](spec/spec-part-01.md#44-network-and-release-qualification)). See the [cost comparison](comparison.md#cost-comparison).
5. **Chain ID isolation and ERC-4337 bundlers.** Any shared `chainId` risk must be declared ([Specification §3](spec/spec-part-01.md#3-assumptions), [§10.2](spec/spec-part-04.md#102-guarantees)). For ERC-4337, run-time bundler acceptance of the P-256 precompile during validation must be verified per network: a pre-release source reading of five open-source bundlers found that four refuse a call to `0x100` during validation under default settings and one accepts it, while the native path is unaffected ([Milestones](milestones.md)).

### Unmet requirements and unqualified networks

A network that lacks the deterministic deployment proxy, cannot preserve canonical contract code, fails EVM or gas-guard checks, or has an unverified P-256 precompile cannot operate glaux accounts until those dependencies are published and qualified there ([Specification §5.1](spec/spec-part-02.md#51-components-and-addresses), [§10.4](spec/spec-part-04.md#104-limits-and-qualification-gates)).

The absence of canonical contracts on an unqualified network does not by itself prove that funds sent to the deterministic address there are permanently lost: if the canonical dependencies are later published and qualified on that network, the account becomes operable at that address ([Specification §10.4](spec/spec-part-04.md#104-limits-and-qualification-gates), [§10.5](spec/spec-part-04.md#105-client-and-contract-obligations)). Even so, clients must show receiving addresses only on qualified networks and warn users before sending funds on unqualified networks ([Client guidance](client-guidance.md); [Specification §10.5](spec/spec-part-04.md#105-client-and-contract-obligations)).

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
