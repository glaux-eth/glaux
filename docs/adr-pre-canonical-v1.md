# Pre-canonical v1 architecture decisions

These decisions define the client policies and supported v1 configuration for the `v0.15.0` release. The core is unaudited — testnets only.

## 1. Post-quantum reserve at account creation

SDK and wallet integrations targeting post-quantum (PQ) readiness default to `m = 2` SLH-DSA-SHA2-128s fingerprints at birth, or `m = 3` where custody for a third key is available. The contract still accepts `m = 0` as an explicit classical-only opt-out. Clients must disclose the consequence before creation. EntryPoint v0.7 is immutable in the core, and `SEL_UPGRADE` requires two distinct current PQ reserve keys. An account created with `m = 0` must first add two reserve keys via `INIT_RESERVE` before it can authorize a core replacement that supports a different EntryPoint. [Specification §6.1](spec/spec-part-02.md#61-reserve-at-creation), [§6.2](spec/spec-part-02.md#62-reserve-vector-and-epoch), [§8](spec/spec-part-03.md#8-code-upgrades)

## 2. Key revocation on lagging networks

Clients use `planMultichainFanout` in `@glaux-eth/sdk` to plan eager delivery of signed key changes to active, funded chains. Dormant chains catch up lazily in `updateNonce` order when next used. Clients must show delivery status and disclose the risk per chain, since a revoked key remains valid on each copy until that copy applies the update. Delivery requires no project-operated relayer or server. [SDK fan-out](sdk.md#multichain-catch-up), [Lagging networks and their risks](multichain.md#lagging-networks-and-their-risks)

## 3. v0.15.0 core cut

`v0.15.0` ships a single pre-audit core cut. The cut rejects module and core upgrade targets whose code begins with `0xef01`, covering the deployed EIP-7702 designator and later versions in that prefix range. The same cut includes the Issue #42 compaction that removes the unused argument from `checkCommitment`. All eight core event layouts are retained, and `Discover(bytes32 indexed slotHash)` continues to provide key-to-account discovery. [Issue #42](https://github.com/glaux-eth/glaux/issues/42), [Module admissibility](spec/spec-part-02.md#510-dispatch-and-standard-interfaces)

The cut rotates `GlauxCold`, `GlauxAccount`, the clone `init_hash`, and `GlauxEntry`. It reuses `P256Verifier`, `GlauxSlhVerifier`, `GlauxChecks`, and `CHECKS_HASH`. The 2,058-byte `GlauxSlhVerifier` remains frozen at runtime hash `0xe12f569992d5fe0c2c122e12f661ee1af45c14df882f3c4f37258f42b4207039`. The per-operation readable EIP-712 structs are covered in [§4](#4-readable-eip-712-structs).

## 4. Readable EIP-712 structs

Retain the per-operation readable EIP-712 structs introduced in `v0.2.0` for `kind = 4` so signers can display operation details. The opaque `GlauxAuthorize(bytes32)` format stays retired. Revisit this decision only on documented device-compatibility findings in Issue #26. [Specification §5.7](spec/spec-part-02.md#57-signature-domains), [Issue #26](https://github.com/glaux-eth/glaux/issues/26)

## 5. Supported scope and ERC-777 reception

The supported pre-audit v1 configuration consists solely of the six core contracts `P256Verifier`, `GlauxSlhVerifier`, `GlauxChecks`, `GlauxCold`, `GlauxAccount`, and `GlauxEntry` (the live four-Sepolia `v0.6.0` deployment and the unbroadcast `v0.15.0` core cut described in [section 3](#3-v0150-core-cut)). All opt-in contracts under `src/modules/` are off by default and outside both the supported v1 configuration and the proposed scope of a core audit. Core replacement modules require separate qualification. [Specification §5.1](spec/spec-part-02.md#51-components-and-addresses), [§8.6](spec/spec-part-03.md#86-qualification-tests-and-evidence)

`GlauxAccount.tokensReceived` (`0x0023de29`) is an empty `pure` hook, and `GlauxAccount` does not implement `IERC1820Implementer.canImplementInterfaceForAddress`. Glaux prohibits ERC-1820 registration on its own paths, so a compliant ERC-777 `send()` to a deployed clone reverts unless the account itself self-registers via a signed user call (`implementer == msg.sender`) or registers a separate implementer contract. Direct zero-value calls to the hook succeed. Standard ERC-20 `transfer` and `transferFrom` are unaffected by the missing registry entry. [Specification §5.9](spec/spec-part-02.md#59-receiving-assets), [ERC-777](https://eips.ethereum.org/EIPS/eip-777), [ERC-1820](https://eips.ethereum.org/EIPS/eip-1820)
