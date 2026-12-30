# Client guidance

This guide defines the operational rules and protocol requirements for wallets and SDKs that integrate glaux. The smart account contract does not depend on any specific app, device, or server; every contract security property is enforced on chain regardless of which client builds a transaction. Client rules close the gaps a contract cannot observe: what the user is shown before signing, which public artifacts are retained outside the signing devices, and whether conflicting authorizations are signed for the same state ([Specification §10.5](spec/spec-part-04.md#105-client-and-contract-obligations)).

The zero-dependency offline verifier (`scripts/tools/verify_address.py`) checks counterfactual addresses and birth proofs. A full end-user wallet application, canonical deployment (and canonical salts), and network qualification remain planned work on the [public roadmap](milestones.md).

See the [client safeguards in the primitive catalogue](primitives.md#22-client-safeguards) for their scope and precedents.

## Client safeguards

Rules 1–10 below summarize the client-side safeguards specified in [Specification §10.5](spec/spec-part-04.md#105-client-and-contract-obligations) and catalogued in [primitives](primitives.md). Rules 11–16 cover module targets, account discovery through `Discover` logs, minimum signer diversity, offline counterfactual verification, opt-in ERC-7579 module hygiene, and native `n = 0` PQ-only birth. None of them is an unstated security assumption of the account contract; each one protects the account holder from operational failure modes that occur off chain.

### 1. Journal before signing and prevent equivocation

Record every state-changing authorization in a durable journal before requesting any signature. Never sign two different classical configuration changes for the same change counter (`updateNonce`), two post-quantum certificates from the same post-quantum root, two MIGRA messages from the same post-quantum root, or two post-quantum module changes (`pqSetModule`) for the same post-quantum root and module epoch. Two conflicting authorizations for the same counter or root create a fork between networks that the contract cannot merge ([Specification §10.5](spec/spec-part-04.md#105-client-and-contract-obligations)).

### 2. Collect all creation proofs before showing the address

Count the signatures the account requires separately from the prompts a person sees. The number of device prompts and user confirmations during creation has not been verified on real signing devices ([Specification §9](spec/spec-part-03.md#9-device-compatibility)).

Do not display an account address for receiving funds until every configured classical key slot and every non-zero post-quantum reserve position has produced its creation proof. Funds sent before creation can become permanently inaccessible if the required creation proofs can no longer be produced. Showing the address late is a client mitigation, not a contract guarantee, because any third party can compute and fund the deterministic address earlier ([Specification §5.8](spec/spec-part-02.md#58-atomic-creation-with-full-proofs)).

### 3. Warn before erasing a device or stranding a reserve

Before the user wipes or retires a device, warn them if that device holds one of only two remaining usable classical keys on any lagging network. When the post-quantum reserve holds a single fingerprint, warn before any addition of a single new fingerprint and before retiring the existing post-quantum key, because adding one fingerprint next to an unavailable key permanently closes the post-quantum path on that account ([Specification §7.5](spec/spec-part-03.md#75-device-replacement)). See [What the user must be warned about](#what-the-user-must-be-warned-about).

### 4. Deliver pending history in order on lagging networks

Before submitting an operation on a lagging network, deliver all pending configuration changes and reserve additions in strict counter order. The contract enforces strict monotonicity on `updateNonce`, `pqRoot`, and `pqEpoch` and rejects skipped steps. On a lagging network, old keys and old reserve fingerprints remain authorized until the corresponding change or certificate arrives there ([Specification §7.4](spec/spec-part-03.md#74-key-replacement-and-deferred-delivery)).

### 5. Store public artifacts outside the signing devices

Keep the complete `BirthSegment` (initial hash opening, all classical creation proofs, and all post-quantum creation proofs), signed configuration changes, reserve additions, and signed post-quantum certificates outside the signing devices. The creation salt is zero and needs no secret backup, and once creation lands on one network the `BirthSegment` can be recovered from that transaction's calldata. Authorizations that were never published on chain cannot be reconstructed if both the artifact and the retired signer are lost ([Specification §7.9](spec/spec-part-03.md#79-recovery)).

### 6. Read nonces and creation state from independent endpoints

A hostile RPC endpoint can lie about spend nonces, change counters, and deployment state. Read the current nonce and configuration state from an independent view before signing, and confirm account creation across a second independent endpoint ([Specification §10.5](spec/spec-part-04.md#105-client-and-contract-obligations)). The contract still validates nonces and commitments on chain, so this rule protects the user's view rather than contract soundness.

### 7. Offer receiving only on qualified networks

Present an account as ready to receive only on qualified networks where the deterministic deployment proxy, canonical glaux contracts, and conforming precompiles have been deployed and verified. On a network without those canonical dependencies, the account cannot operate until they are published and qualified there. No network is declared qualified yet; account creation is planned on Ethereum, Base, and Arbitrum, and the final set depends on deployment and support ([Specification §5.1](spec/spec-part-02.md#51-components-and-addresses), [milestones](milestones.md)).

### 8. Display the account address, never the account implementation

Always display the clone address as the destination for funds. Never present the shared account implementation (`GlauxAccount`) as a receiving address. The implementation contract can receive native value or tokens sent to it by mistake, but an account can never be created at its address and those funds cannot be used by any account ([Specification §10.5](spec/spec-part-04.md#105-client-and-contract-obligations)).

On networks that apply EIP-7702, immediate receipt of empty-calldata calls is guaranteed only at the address of the canonical clone. Attaching an EIP-7702 delegation directly to `GlauxAccount` is outside the specification and can execute the installed module even on a zero-value call. A glaux account is only the CREATE2 clone.

### 9. Send `publishConfig` on its own

Send `publishConfig` on its own: never batch it with value or other calls. A concurrent first publication of the same state makes the batch revert with `Duplicate`.

The contract allows at most one permissionless `publishConfig` call per `(updateNonce, pqEpoch)` configuration state on each copy ([Specification §7.9](spec/spec-part-03.md#79-recovery)). See [Using `publishConfig`](#using-publishconfig) for `Duplicate` and `BadConfig` handling.

### 10. Sign per-call gas budgets and verify receipts

Sign a gas budget for each call. For ERC-4337, derive callGasLimit from the signed budgets; do not rely on a bundler estimate alone. A successful batch supplies each call with its signed gas budget. A target may still report success after an internal failure. A transfer to an address without code may also succeed. Check the intended effect from the receipt and target events.

See [Gas budgets and receipts](#gas-budgets-and-receipts) for native gas estimation and receipt checks.

### 11. Check module code before signing `OP_SET_MODULE`, `MIGRA`, or `pqSetModule`

Before signing `OP_SET_MODULE`, `MIGRA`, or `pqSetModule` that names a nonzero module address, or committing one at native PQ birth, read `eth_getCode(module)` from an independent endpoint on every network where the account exists or is expected to operate. Refuse any `0xef01` prefix, including EIP-7702 `0xef0100` and EIP-7851 `0xef0101`, and refuse EOF magic `0xef00`. A delegation indicator’s `EXTCODEHASH` covers the indicator itself. On deployed code, run `checkModuleCode` and compare the returned hash with the intended runtime hash. The helper also rejects empty code and executable `SELFDESTRUCT`, `CALLCODE` and unpinned `DELEGATECALL`.

The `v0.15.0` core blocks forwarding on every module route when target code begins with `0xef01`. The deployed `v0.6.0` core checks the `0xef0100` designator prefix. The unknown-selector branch reverts with `NoModule()`, module `validateUserOp` returns `1` with zero prefund, and delegated `isValidSignature` returns `0xffffffff`. A classical copy with a module installed through `OP_SET_MODULE` retains its built-in classical spend and ERC-1271 quorum check. In PQ mode, the built-in `pqSpend` path stays available on the base copy. [Specification §5.10](spec/spec-part-02.md#510-dispatch-and-standard-interfaces), [§6.5](spec/spec-part-02.md#65-spending-after-migra)

Counterfactual signing can commit a module before deployment on a target network with empty code. Verify the intended runtime and its hash before signing, then run the live `checkModuleCode` and hash check on that network once the module is deployed. Prefer module addresses whose code is deployed by `CREATE2`. An address controlled by a private key can acquire an EIP-7702 designator on any network later.

### 12. Verify `Discover` candidates before trusting them

The account emits `event Discover(bytes32 indexed slotHash)` for every classical slot at hybrid creation and for the incoming key of every `REPLACE` and `ADD`. Any contract can emit a log with the same signature and topics. Any installed module running by `DELEGATECALL` in a genuine clone's frame can emit forged `Discover` and `Configured` logs from the account address. This includes modules installed before `MIGRA` through `OP_SET_MODULE`. A `Discover` log therefore proves nothing about its emitter ([Specification §7.10](spec/spec-part-03.md#710-errors-and-events)).

When a client looks up accounts through `eth_getLogs` with `topics = [DISCOVER_TOPIC, slotHash]`, it must treat each emitter only as a candidate. Before it displays, funds, reports balances for, or signs for a candidate, all three checks must pass at one fixed block `B` of the same chain history ([Specification §7.9](spec/spec-part-03.md#79-recovery)):

1. **Code.** `eth_getCode(acct, B)` equals exactly the 52-byte glaux clone runtime `0x3615603257363d3d373d3d3d363d73 ‖ I ‖ 0x5af43d82803e903d91603057fd5bf35b00`, where `I` is the canonical `GlauxAccount` address of a qualified release.
2. **State.** `eth_getStorageAt(acct, STATE_SLOT, B)` has `ANCHORED` set and both `MODE_PQ` and `UPGRADED` clear. Reject every candidate with `MODE_PQ` or `UPGRADED` set, whatever its logs and other storage show: classical slots authorize nothing under `MODE_PQ`, an upgraded copy runs a replacement core, and module or replacement code could have forged `Discover` and `Configured` logs. When `moduleEpoch > 0`, apply step 3 even if the module has since been removed. Earlier delegated calls could have emitted logs from the account address.
3. **History.** The configuration rebuilt from authenticated birth and update calldata through `B`, corroborated by the candidate's own `Configured`, `KeyChanged`, and `PqChanged` events, matches `STATE_SLOT` and `pqRoot()` at `B`, and the queried `slotHash` occupies an active slot in `h[0..n-1]`. Verify any `OP_SET_MODULE` transitions and reject logs from delegated calls as proof of classical registration. This rejects keys that were replaced or removed after their `Discover` log.

See [Rebuilding configuration and post-quantum state from the chain](#rebuilding-configuration-and-post-quantum-state-from-the-chain).

### 13. Require minimum signer diversity before funding

Before displaying a funding address, require at least two independent key kinds or physically separate devices by default. Warn whenever one device, app session or sync account can sign for two slots. Different key kinds alone do not establish independence. [Custody profiles](#custody-profiles)

### 14. Verify counterfactual addresses and all birth proofs offline before funding

Before displaying or funding any counterfactual glaux address (hybrid or `n = 0` PQ-only), verify both the deterministic `CREATE2` clone address and every attached birth proof (classical `BIRTH` and post-quantum `BIRTHPQ`) offline against the target deployment manifest:

```bash
python3 -I -S scripts/tools/verify_address.py --proofs all \
  --init-hash "$GLAUX_INIT_HASH" birth-artifact.json
```

Set `GLAUX_INIT_HASH` to the independently verified clone initcode hash for the target deployment. The example checks the proofs but leaves independent key expectations unverified. For `VERIFIED`, add `--expect-curve-key KIND:HEX` and `--expect-pq-pk HEX32` for every applicable key, plus `--expect-module ADDR:HEX32` and `--expect-init-policy HEX32` for a nonzero initial module. Check the certificate status even on exit `0`, which also covers `PARTIAL_VERIFIED`.

Running Python with `-I -S` executes the zero-dependency verifier in isolated mode without loading `site` or site-packages. The script performs no network calls. Reject any address whose recomputed commitment, `initHash`, duplicate-key check, initial module triple (`n = 0`), or creation proofs fail verification.

### 15. Keep ERC-7579 OFF by default and expose the `O(1)` kill-switch

Personal wallet clients must keep ERC-7579 **off by default**. If the holder enables `Glaux7579Adapter`, the client must apply the following safeguards.

- **Verify target bytecode and code hash on every target network** before committing a module at `n = 0` birth or signing `OP_SET_MODULE = 5`, `MIGRA`, or `SEL_PQ_MODULE`. Apply `checkModuleCode` to deployed bytecode, including its `0xef01`, `0xef00` and unsafe-opcode checks. [Rule 11](#11-check-module-code-before-signing-op_set_module-migra-or-pqsetmodule)
- **Journal module epochs before signing** so conflicting module changes cannot fork lagging networks.
- **Keep the `O(1)` kill-switch one step away.** Every delegated module frame is checked on return by the **8-slot core frame guard** (`_moduleFrameFault`). Any change to the eight core-guarded storage slots (state word, post-quantum root, module and scheme records, published-configuration key, and initialization policy) outside the transitions allowed by [Specification §5.10](spec/spec-part-02.md#510-dispatch-and-standard-interfaces) reverts the whole call. The holder retains an **`O(1)` kill-switch**. A quorum-signed epoch rotation or module revocation cuts off module authority on each network where it is delivered. Lagging networks keep the old module until delivery. A fresh `initPolicyHash` for the new activation orphans adapter state pre-written for a future epoch. On a copy whose core has been replaced (`UPGRADED`), the replacement core preserves `INIT_POLICY_SLOT`, so only the epoch rotation applies there.
- **Deliver module changes on their own.** `OP_SET_MODULE` is valid only through `config` and is rejected inside `updateAndSpend`. EIP-712 (kind 4) seats sign the readable `GlauxModuleConfigVote` struct, which clients must display.
- **Disclose module risk.** Delegated code can use account storage and make outgoing calls. Warn users to install only audited, hash-pinned deployments and sub-modules. Compatibility with specific third-party ERC-7579 modules is not yet verified.

### 16. Handle native `100% PQ-only` birth (`n = 0`) and `CompactModule v2` explicitly

For a native `n = 0` account, the client must apply the following checks.

- **Require `m >= 2` (recommend `m >= 3`) distinct `SLH-DSA-SHA2-128s` fingerprints** and collect every `BIRTHPQ` possession proof before showing the address.
- **Verify any initial module commitment.** When pairing `n = 0` birth with `CompactModule v2` (Falcon-512 singleton supporting ERC-4337 v0.7 `validateUserOp` and optional paymasters), verify the pinned `CompactModule v2` bytecode hash and apply the `checkModuleCode` rules on each target network before deriving the address. For a network awaiting deployment, apply the counterfactual signing rule above.
- **Compare module commitments across networks.** Constructor-baked ERC-20 rules can make `initialModuleCodeHash` chain-specific because token addresses differ. That changes the `n = 0` birth commitment and account address. For identical addresses, create with a zero initial module, code hash and policy hash, then install each network's module after birth through `SEL_PQ_MODULE`.
- **Submit creation via `GlauxEntry` (native path only).** Because `SLH-DSA` birth proofs exceed ERC-7562 mempool limits, `n = 0` birth always uses the native `GlauxEntry` path. Once initialized, daily spending can route through `CompactModule v2` over ERC-4337 v0.7 (with optional paymaster), while built-in two-key `SLH-DSA` spending (`pqSpend`) provides a fallback on the base core.
- **Retain the account address or `BirthSegment` off device.** Native initialization emits no `Discover` log. Key-based discovery excludes copies with `MODE_PQ` or `UPGRADED` set. Use the retained locator to verify the signed birth calldata and derived clone address.

## Custody profiles

These examples assume one holder. Physical devices and prompt counts still need [qualification](evidence.md#verification-matrix).

| Profile | Key placement | Client check |
| --- | --- | --- |
| Daily phone | Device key (kind 1) and synced passkey (kind 2) for `A+B`. Two separate signers elsewhere for `C+D`. | If one session can use both daily keys, flag a single compromise domain outside the [independence assumptions](threat-model.md#correlated-key-quorum-and-third-party-supplied-key-assurance). Test both exit signers without the phone, sync account or original app. |
| Security keys | Three or four FIDO2 keys (kind 2) stored separately. | Check user presence and verification. Use `auditPasskeyRpIds` to flag shared relying party IDs. Test access if the original domain disappears. |
| Hardware wallets | Three or four hardware wallets (kind 4), or two plus two security keys. | Check for shared seeds. Test EIP-712 display without a domain `chainId`. Independently decode the calls behind `callsHash`. |
| Native post-quantum | Two to four `SLH-DSA-SHA2-128s` keys and no classical keys. | With two keys, losing one ends built-in spending. Recommend at least three. Keep the address or `BirthSegment` off device because native PQ birth emits no `Discover` log. |

For a hybrid account before `MIGRA`, [`GlauxClassicalPolicyModule`](glossary.md#glauxclassicalpolicymodule) is an opt-in module, off by default. Display the rolling 24-hour asset and recipient caps, the configured transfer delay (1 hour to 30 days) and the optional guardian’s freeze and cancellation powers. A freeze applies only to the module. Two current classical keys can still spend through the core. Keep the exit signers independent even when the policy is enabled.

Keep the [recovery records](#5-store-public-artifacts-outside-the-signing-devices) outside the signing devices. Keep credential handles and other signer metadata out of public broadcasts. See the [Independent Exit Profile](#optional-independent-exit-profile-and-recovery-descriptor).

## Key types and signing rules

The user and the client choose the keys. Two-of-three protection against a single compromise works only if two keys cannot be used from the same place, such as one unlocked device or one sync account; distinct public keys alone do not establish that separation ([Specification §10.2](spec/spec-part-04.md#102-guarantees)).

The account contract accepts a closed set of four classical key types, combinable in any mix across the three or four slots, including all slots of the same type ([Specification §5.2](spec/spec-part-02.md#52-key-types)). No operation can add a new classical key type to an existing account.

| Key type (`kind`) | Public material and signature format | Intended device class (product compatibility unverified) |
|---|---|---|
| `P256_RAW` (`1`) | 64-byte public point `x ‖ y`; 64-byte signature `r ‖ s` over the role digest. | Device secure elements that sign raw P-256 digests. |
| `P256_WEBAUTHN` (`2`) | 64-byte public point `x ‖ y`; `adLen(1) ‖ authenticatorData ‖ cfLen(2) ‖ clientDataFields ‖ r(32) ‖ s(32)`. `adLen` in `[37, 255]`; total `clientDataJSON` at most 2,048 bytes (`cfLen` at most 1,966 bytes); UP and UV flags (`0x05`) required. | Passkeys in password managers and FIDO2 security keys. |
| `SECP256K1_RAW` (`3`) | Non-zero 20-byte address; 64-byte EIP-2098 compact signature `r ‖ vs` with low `s` directly over the role digest. | Client-managed software keys. |
| `SECP256K1_EIP712` (`4`) | Non-zero 20-byte address; 64-byte EIP-2098 compact signature `r ‖ vs` over a readable, role-specific EIP-712 struct (see [Readable typed data for key type 4](#readable-typed-data-for-key-type-4)) with domain name `"Glaux"`, version `"1"`, and `verifyingContract` equal to the clone address, omitting `chainId`. | Software and hardware wallets that do not sign raw digests directly. |

Compatibility of specific hardware wallets, passkey providers, and FIDO2 keys has not yet been verified. Clients must qualify real signer output before enrolling a device class, including WebAuthn `clientDataJSON` prefix layout (`{"type":"webauthn.get","challenge":"<43-char base64url(d)>",` followed by `clientDataFields` and `}`), user-verification flags, and wallet handling of an EIP-712 domain without `chainId`. The account contract does not inspect `rpIdHash` or `signCount`, accepts P-256 `s`/`n - s` malleability (never use signature bytes as identifiers), and verifies P-256 through the network precompile at `0x100` (EIP-7951 / RIP-7212). When `0x100` does not return 32 bytes equal to `1`, the account runs a two-vector probe (known valid vector, then bit-flipped digest) and falls back to deterministic `P256SoftVerifier` unless `0x100` accepts the first and refuses the second ([Specification §5.2](spec/spec-part-02.md#52-key-types)). An acceptance by `0x100` on the first call is never re-checked, so a precompile that always returns `1` remains a network trust assumption.

Never expose a classical key belonging to a glaux account to an untyped raw-hash signing API outside the specified signing domains. All retired off-chain possession-proof schemes are disallowed: classical keys sign only the contract-verified digests in [Specification §5.7](spec/spec-part-02.md#57-signature-domains).

**Verify intent independently of the requester.** For every operation, at least one of the two signing devices or clients must rebuild the operation from the bytes that will be submitted: decode the calls, recompute `d_F` and the votes, and show the decoded fields. It must not use a description or a digest supplied by the requester. Never sign a digest supplied by a third party. A key of type `4` signs readable typed fields, so a hardware wallet can display the counter, nonce, expiry, `chainId` where present, and slot binding. The call batch, user operation, and message still appear only as hashes (`callsHash`, `userOpHash`, `hash`). Pair the key with a client that shows the decoded operation before requesting the signature, and check that the fields shown on the device match it. Use a WebAuthn credential and RP ID dedicated to glaux. Never use `eth_sign`. Sign key type `3` only from software that computes the digest from the fields. Keep each glaux key dedicated to glaux. If no signer of the pair verifies the operation independently, the two-key threshold does not protect against a requester who deceives both signers ([threat model](threat-model.md#declared-limits)).

### Per-slot vote framing and digest construction

All compact account operations use big-endian integers with no ABI padding and a closed grammar where every operation must consume its calldata exactly ([Specification §5.6](spec/spec-part-02.md#56-compact-calldata-format)). Struct hashes that specify `abi.encode` use standard ABI encoding inside the hash preimage.

For clone address `A`, every family base digest is `d_F = keccak256(0x19 ‖ 0x00 ‖ A ‖ structHash)`. For every operation authorized by two current classical keys (`SPEND`, `CONFIG`, `USEROP`, and `MESSAGE`), each voter signs its own per-slot vote rather than the shared base digest ([Specification §5.7](spec/spec-part-02.md#57-signature-domains)):

```text
vote_A(d_F, i, h) = wrap_A(keccak256(abi.encode(VOTE_TYPEHASH, d_F, uint8(i), h)))
```

Here `i` is the voter's slot index in the pre-state (`i0 < i1`), and `h` is the voter's typed slot hash `slotHash(kind, key)` authenticated by the pre-state opening. Clients reconstruct `d_F` and both `vote_A` values from the account address, header, and pre-state key material, then apply each slot's key backend to its own vote. A key of type `4` instead signs the readable struct for its role, which carries the same operation fields together with `voterIndex = i` and `voterSlotHash = h` (see [Readable typed data for key type 4](#readable-typed-data-for-key-type-4)). For `REPLACE` and `ADD`, the incoming candidate key signs the `CONFIG` base digest `d_CONFIG` directly as its possession proof (a type `4` candidate signs `GlauxConfig` under the account's EIP-712 domain), and `INIT_RESERVE` binds `d_CONFIG` inside `PQRESERVEKEY`. Authorizations produced under any earlier framing without per-slot votes must be re-signed. Residual quorum independence for correlated or third-party keys remains open work ([threat model](threat-model.md)).

### Readable typed data for key type 4

A `SECP256K1_EIP712` (`kind = 4`) signer does not sign the per-slot vote digest, and it does not sign an opaque digest wrapped in typed data. Every type `4` signature covers one flat EIP-712 struct for the signer's role, under the domain `EIP712Domain(string name,string version,address verifyingContract)` with `name = "Glaux"`, `version = "1"`, and `verifyingContract` equal to the clone address. The domain carries no `chainId` ([Specification §5.2](spec/spec-part-02.md#52-key-types)).

| Role of the type `4` signer | EIP-712 primary type |
|---|---|
| Creation proof for its slot (`BIRTH`) | `GlauxBirth(bytes32 config,uint8 index,bytes32 subject)` |
| Incoming candidate in `REPLACE` or `ADD` | `GlauxConfig(uint16 updateNonce,uint8 op,uint8 index,bytes32 subject,bytes32 newSalt)` |
| Current voter in `REPLACE`, `ADD`, or `REMOVE` | `GlauxConfigVote(uint16 updateNonce,uint8 op,uint8 index,bytes32 subject,bytes32 newSalt,uint8 voterIndex,bytes32 voterSlotHash)` |
| Current voter in `INIT_RESERVE` | `GlauxReserveConfigVote(uint16 updateNonce,bytes32 oldPqRoot,uint32 newPqEpoch,bytes32[4] newKeyIds,bytes32 newSalt,uint8 voterIndex,bytes32 voterSlotHash)` |
| Current voter in `OP_SET_MODULE` | `GlauxModuleConfigVote(uint16 updateNonce,address module,bytes32 moduleCodeHash,bytes32 initPolicyHash,bytes32 newSalt,uint8 voterIndex,bytes32 voterSlotHash)` |
| Current voter in a native spend (`SPEND`) | `GlauxSpendVote(uint256 chainId,uint64 nonce,uint40 validUntil,bytes32 callsHash,uint8 voterIndex,bytes32 voterSlotHash)` |
| Current voter in an ERC-4337 user operation (`USEROP`) | `GlauxUserOpVote(bytes32 userOpHash,uint40 validUntil,uint8 voterIndex,bytes32 voterSlotHash)` |
| Current voter in an ERC-1271 message (`MESSAGE`) | `GlauxMessageVote(uint256 chainId,bytes32 hash,uint40 validUntil,uint8 voterIndex,bytes32 voterSlotHash)` |

- **Slot binding.** `voterIndex` and `voterSlotHash` give a type `4` vote the same slot binding as `GlauxVote` gives the other key types: the voter's slot index in the pre-state and its typed slot hash `slotHash(4, address)`.
- **Array encoding.** In `GlauxReserveConfigVote`, `newKeyIds` is encoded as EIP-712 specifies for a fixed-size array: `keccak256(abi.encodePacked(id0, id1, id2, id3))`.
- **Network binding.** `GlauxSpendVote` and `GlauxMessageVote` carry `chainId` as a struct field, and `GlauxUserOpVote` binds it through `userOpHash`, so the domain stays identical on every network while spends, user operations, and messages stay bound to one network. Creation, configuration, and reserve structs carry no `chainId`, so one signature remains deliverable on every network.
- **Hashed fields.** `config`, `subject`, `newSalt`, `oldPqRoot`, `newKeyIds`, `callsHash`, `userOpHash`, `hash`, and `voterSlotHash` still appear as 32-byte values. The signing client must recompute each one from the decoded operation and show the decoded content.
- **Retired wrapper.** The account does not accept signatures over the former `GlauxAuthorize(bytes32 digest)` wrapper. Re-sign any such authorization with the struct for its role.

### Signing rules by operation

- **Native spend (`glaux.spend`).** Bind `chainId`, current spend `nonce`, non-zero `validUntil`, and `callsHash` (including each call's positive `minCallGas`). Collect two current classical slot votes. A spend with zero calls is valid and can cancel an unsubmitted spend for the same nonce ([Specification §7.1](spec/spec-part-03.md#71-native-spending)).
- **ERC-4337 user operation.** Target EntryPoint v0.7 (`0x0000000071727De22E5E9d8BAf0edAc6f37da032`). For a classical operation, encode `op.callData` with selector `glaux.execute4337WithCallGas`, followed by the full 32-byte `expectedConfig`, 2-byte `expectedUpdateNonce`, and `Calls`. Clients and SDKs must reject the obsolete `glaux.execute4337` selector during decoding and never emit it, because non-empty unknown calldata follows module dispatch even when it carries ETH. Bind `userOpHash` and a non-zero `validUntil` in `USEROP`, collect two current classical slot votes, use EntryPoint's nonce, and show the user the absolute cost ceiling before signing. EntryPoint enforces `validUntil`. While `MODE_PQ` is clear, `execute4337WithCallGas` rechecks `expectedConfig` and `expectedUpdateNonce` before any call; if an earlier operation in the same bundle executed MIGRA (`MODE_PQ = 1`), it reverts with `BadState()`. Post-MIGRA user operations use a module selector in `callData` ([Specification §7.2](spec/spec-part-03.md#72-erc-4337-spending)).
- **ERC-1271 message (`isValidSignature`).** Bind `chainId`, message `hash`, and a non-zero `validUntil`, and collect two current classical slot votes. Present every message signature as an authorization, not a harmless gesture, because it leaves no nonce trace on chain. Expect `0x1626ba7e` for valid signatures and `0xffffffff` otherwise; on `eth_call` (`STATICCALL`) or zero-value `CALL`, base validation does not revert unless the frame runs out of gas, whereas calling the `nonpayable` entry point with positive value reverts ([Specification §7.3](spec/spec-part-03.md#73-message-signatures)).
- **Post-quantum signatures (SLH-DSA-SHA2-128s).** Use Pure SLH-DSA-SHA2-128s (FIPS 205) with an empty context string and the exact 32-byte digest as message, with no external prehash. Each `PqSig` is 7,889 bytes (`index(1) ‖ pk(32) ‖ sig(7,856)`); a `PqPair` is 15,778 bytes with strictly increasing reserve positions `a < b`. Clients should generate hedged SLH-DSA signatures with a fresh 16-byte `opt_rand` per invocation from a qualified entropy source and track cumulative signing counts across all installations over the key's lifetime; the contract cannot check randomness or offline counters on chain ([Specification §6.1](spec/spec-part-02.md#61-reserve-at-creation)).

### Future post-quantum schemes

Today, the post-quantum reserve accepts only SLH-DSA-SHA2-128s fingerprints; ML-DSA and draft schemes are excluded from the reserve ([Specification §6.1](spec/spec-part-02.md#61-reserve-at-creation)). After MIGRA, the design allows two post-quantum keys to install an optional post-quantum module to add a lighter everyday post-quantum scheme when one becomes practical and qualified ([Specification §6.5](spec/spec-part-02.md#65-spending-after-migra), [post-quantum](post-quantum.md)). No such module is qualified today; it is planned work on the [public roadmap](milestones.md). See [keys and signatures](keys-and-signatures.md) for the complete key-type reference.

## Creation ceremony and address display

### Collecting keys, reserve fingerprints, and proofs

glaux supports two deterministic creation modes, neither requiring a seed phrase, deployer key, or single-ECDSA root key ([Specification §1.1](spec/spec-part-01.md#11-intent)):

- **Hybrid birth (`n = 3` or `4`, `m = 0..4`).** The client must register reserve fingerprints where hardware supports them. Zero or one gives no post-quantum authority. Two usable reserve keys can authorize migration. They can also authorize a replacement core before migration. Ordinary classical spending requires no SLH-DSA verification. [Specification §6.1](spec/spec-part-02.md#61-reserve-at-creation), [§8](spec/spec-part-03.md#8-code-upgrades)
- **Native `100% PQ-only` birth (`n = 0` classical slots, `2 <= m <= 4` `SLH-DSA` fingerprints).** Zero classical keys exist from block 0 (`MODE_PQ` is active immediately), and the creation commitment can bind an initial daily post-quantum module (such as `CompactModule v2` for Falcon-512 ERC-4337 v0.7 spending with optional paymaster) directly into the `CREATE2` address.

Because no contract constructor reads the chain ID, the same deployment manifest and initial configuration produce the same `CREATE2` clone address on every eligible EVM network, independent of who pays for creation ([Specification §5.1](spec/spec-part-02.md#51-components-and-addresses)). Before showing any counterfactual address to receive funds, run `python3 -I -S scripts/tools/verify_address.py --proofs all` to verify the `CREATE2` address and all birth proofs offline (see [rule 14](#14-verify-counterfactual-addresses-and-all-birth-proofs-offline-before-funding)).

### Submitting creation: native path, ERC-4337, and ERC-6492

- **Native creation via `GlauxEntry`.** For the first outgoing transaction, call `GlauxEntry` with `c(32) ‖ birthLen(2) ‖ BirthSegment(birthLen) ‖ accountCallData`. `GlauxEntry` deploys the 52-byte clone if missing, runs `initialize` if `ANCHORED` is off, and forwards `accountCallData` and all `msg.value` in a single `CALL` ([Specification §5.8](spec/spec-part-02.md#58-atomic-creation-with-full-proofs)). If `initialize` or the forwarded call reverts, the whole transaction reverts.
- **Accounts with post-quantum fingerprints (`m >= 1`).** Use the native `GlauxEntry` path only. Canonical ERC-4337 mempool rules (ERC-7562: 8,192-byte maximum user operation size and 500,000 verification gas limit) cannot admit SLH-DSA creation proofs (`PqPair` alone is 15,778 bytes, and a single verification exceeds the verification gas limit), so creation with fingerprints is outside ERC-4337 mempool admission and paymaster creation flows ([Specification §7.2](spec/spec-part-03.md#72-erc-4337-spending)).
- **Atomic creation and migration (`birth + SEL_MIGRA`).** A hybrid account with two reserve keys can create an unborn copy and switch it to `MODE_PQ` in one native transaction via `GlauxEntry` (`c(32) ‖ birthLen(2) ‖ BirthSegment(birthLen) ‖ SEL_MIGRA calldata` with zero value; see [post-quantum design](post-quantum.md#creating-and-migrating-in-one-transaction)). For an account with no classical keys, use native `n = 0` birth instead.
- **Accounts without fingerprints (`m = 0`) on ERC-4337.** Encode ERC-4337 `initCode` as `GlauxEntry ‖ c(32) ‖ birthLen(2) ‖ BirthSegment` with **no** trailing `accountCallData`. Run-time bundler acceptance—including P-256 precompile calls during validation and self-call creation—remains open after read-only Sepolia gas estimates ([PQ/AA matrix](pq-aa-matrix.md), [milestones](milestones.md)); the native path is unaffected.
- **Recovering from `AA10` on the zero-fingerprint ERC-4337 path.** `GlauxEntry` intentionally does not restrict callers to `senderCreator` (preserving native creation and ERC-6492 simulation). If another party deploys or initializes the clone before the first user operation lands, EntryPoint rejects the operation with `AA10`. Inspect the clone's address, code, and `state()` on chain, drop `initCode`, and re-sign a fresh user operation: if `ANCHORED` is set and matches `c`, submit the ordinary signature prefix only; if the clone exists with `state() == 0`, append the complete `BirthSegment` after the signature prefix in `userOp.signature` so `validateUserOp` runs `initialize`; or submit through native `GlauxEntry` ([Specification §5.8](spec/spec-part-02.md#58-atomic-creation-with-full-proofs)).
- **ERC-6492 pre-creation sign-in.** Supply `GlauxEntry` as factory and `c(32) ‖ birthLen(2) ‖ BirthSegment` (with no trailing `accountCallData`) as `factoryCalldata` ([Specification §7.3](spec/spec-part-03.md#73-message-signatures)). Local end-to-end tests (`test/entry/GlauxErc6492E2E.t.sol`) and counterfactual Sepolia `eth_call` probes pass; external third-party ERC-6492 verifiers on public networks remain unverified, and accounts with post-quantum fingerprints stay outside ERC-6492.

## Journal and delivery order

Configuration changes, reserve additions, post-quantum certificates, and MIGRA carry no `chainId` and no expiry, so each authorization is signed once and delivered to every network either immediately or lazily as needed ([Specification §5.7](spec/spec-part-02.md#57-signature-domains), [multichain](multichain.md)).

### What the journal must store

Before signing any chain-agnostic authorization, write a journal record persisted outside the signing devices ([Specification §10.5](spec/spec-part-04.md#105-client-and-contract-obligations)):

- Account address, operation type, and exact target state identifiers: next `updateNonce` for `REPLACE`, `ADD`, `REMOVE`, `INIT_RESERVE`, and `OP_SET_MODULE`; `oldPqRoot` and `newPqRoot` for post-quantum certificates; `pqRoot` for MIGRA; `pqRoot` and `nextModuleEpoch` for `pqSetModule`.
- For classical changes: the two signing slot indices, their typed public keys, the `newSalt`, the incoming candidate key and possession proof (for `REPLACE` / `ADD`), or the old/new reserve vectors and `ReserveProofs` (for `INIT_RESERVE`).
- For post-quantum authorizations: the two signing reserve positions, public keys, SLH-DSA signatures, and every new-key `PQCERTKEY` proof in ascending position order.
- For a core upgrade, journal the account, destination, expected runtime hash, epoch, expiry, and current PQ root before signing; verify the destination runtime and layout on each network before delivery ([Specification §8.1](spec/spec-part-03.md#81-upgrade-requirements)).

Before signing, refuse any request that conflicts with an existing journal entry for the same counter or root, and never pre-sign MIGRA with a non-zero module address. To supersede an already-signed MIGRA, first sign and deliver a post-quantum certificate that changes `pqRoot`, then sign a fresh MIGRA on the new root; the earlier MIGRA remains deliverable on any copy still at the old root.

### Ordered delivery and transport reconstruction

When acting on a lagging network, query its current `updateNonce`, `pqRoot()`, and `MODE_PQ` flag, then deliver every missing authorization in exact historical order:

- **Module changes in classical history.** Deliver an `OP_SET_MODULE` block through `config` before replaying later classical updates. It consumes an `updateNonce` and can sit between two batches of deferred updates. Journal the module address, code hash, and initialization policy hash with the signed block. [Specification §7.4](spec/spec-part-03.md#74-key-replacement-and-deferred-delivery)
- **Delivery policy (eager or lazy).** Clients can submit signed changes immediately on active networks to shorten the stale-key window, or defer them until needed. Before MIGRA, use `config` for one classical update or `updateAndSpend` for 1–255 ordered classical updates followed by a separately authorized spend on that network. `updateAndSpend` rejects an `OP_SET_MODULE` block with `BadEncoding`, so deliver each module change through standalone `config` between batches. Deliver 1–4 certificates per call through `pqCert` under either policy, before or after MIGRA. When the holder authorizes migration, up to four pending certificates can travel at the head of `migra`. Deliver any earlier certificates through `pqCert` first. Any submitter can relay the complete authorization and the openings required by the target copy ([Specification §6.3](spec/spec-part-02.md#63-deferred-post-quantum-certificate)).

```mermaid
flowchart TD
  S["Sign classical configuration change"] --> Q{"Client delivery choice"}
  Q -->|"Immediate (eager)"| A["Submit via config to active networks"]
  Q -->|"Deferred (lazy)"| B["Retain signed update outside signer"]
  B --> C["Deliver ordered history via updateAndSpend or config"]
  A --> V["Verify local final state and receipt"]
  C --> V
```

*Immediate delivery limits stale-key exposure on funded networks; deferred delivery reduces upfront transactions. Neither option revokes keys on a network copy until that copy applies the update.*
- **Combined classical delivery and spend (`glaux.updateAndSpend`).** Pack `k` pending `UpdateBlock` entries excluding `OP_SET_MODULE` (`1 <= k <= 255`) in `updateNonce` order, each opened against the intermediate state produced by the previous block, followed by the final spend opened against the resulting configuration.
- **Removing a key in another slot.** `ADD` applies only to slot `3` when `n == 3`, and `REMOVE` applies only to slot `3` when `n == 4`. To drop a different key from a four-key account, build two consecutive blocks: first `REMOVE` slot `3`, then `REPLACE` the target slot with the key formerly in slot `3`. `REMOVE` leaves the post-quantum reserve intact.
- **Rebuilding transport openings without re-signing.** The opening bytes in calldata (`CurveOpening` and `HashOpening`) are transport envelopes, not the signed authorization itself.
  - When delivering a standalone post-quantum certificate (`glaux.pqCert`) while `MODE_PQ` is off on a network whose classical keys or salt have changed since signing, rebuild `HashOpening` from that copy's current classical slots and salt while keeping `oldPqRoot`, `newPqRoot`, `PqPair`, and `NewKeyProofs` unchanged.
  - When delivering a classical `REPLACE`, `ADD`, or `REMOVE` block after a post-quantum certificate has already updated `pqRoot` on that copy, rebuild `CurveOpening`, `oldPqRoot`, and `oldSalt` to match the copy's current state while preserving `updateNonce`, `op`, `index`, `subject`, `newSalt`, and all signatures.
  - Never rewrite the fields of an `INIT_RESERVE` authorization to skip a certificate, alter required signing slots, or rebuild `expectedConfig` or `expectedUpdateNonce` inside a signed ERC-4337 user operation (both are bound by `userOpHash`). Halt delivery if a prior change removed a required signer or created a divergent history.
- **Reserve additions (`INIT_RESERVE`) and MIGRA ordering.** Deliver any `INIT_RESERVE` block signed while `m < 2` in `updateNonce` order before any certificate or MIGRA built on the resulting root. MIGRA and its leading certificates (`0 <= k <= 4`) use `PqOpening`, so intervening classical `REPLACE`, `ADD`, and `REMOVE` blocks do not invalidate MIGRA ([Specification §6.4](spec/spec-part-02.md#64-migra)).
- **Offering MIGRA and operating after MIGRA.** Clients must make MIGRA available on a hybrid base copy with `MODE_PQ` clear and at least two reserve keys without requiring a server; include up to four pending certificates at the head of MIGRA (deliver earlier ones via `pqCert` first) and sign the MIGRA tail over the resulting root ([post-quantum design](post-quantum.md#migra-who-when-and-what-changes)). Verify `MODE_PQ` on each copy before treating classical authorization as disabled. After MIGRA, build `glaux.pqSpend` against the current `pqRoot()`; check the deployed code and code hash of any optional module and refuse the `0xef01` prefix ([rule 11](#11-check-module-code-before-signing-op_set_module-migra-or-pqsetmodule)), and fall back to built-in `pqSpend` whenever the module is absent or unusable and `UPGRADED` is clear.
- **ERC-4337 and ERC-1271 under `MODE_PQ`.** From native birth or after MIGRA, the base core forwards `validateUserOp` (non-`SEL_EXEC4337` selectors) and `isValidSignature` to an admissible pinned module and otherwise returns `1` / `0xffffffff`, while `execute4337WithCallGas` reverts with `BadState()`. Stop building classical ERC-4337/ERC-1271 payloads for copies in `MODE_PQ` and use the module's formats or built-in `glaux.pqSpend` on the base core ([Optional post-quantum module](post-quantum.md#optional-post-quantum-module)).

## Gas budgets and receipts

Under Glamsterdam, a plain ETH transfer that first funds a fresh counterfactual `CREATE2` address or sweeps ETH to a fresh EOA uses 204,600 gas, an increase of 183,600 gas over the 21,000-gas baseline. Wallets and callers must use `eth_estimateGas` for the actual transaction and never hardcode a `gasLimit` of 21,000.

Every spend—native classical, ERC-4337, or built-in post-quantum—binds a positive `minCallGas` (`uint32` in `[1, 2^32 - 1]`) for every call in the batch. Before executing each `CALL`, the account checks that remaining gas (after the fixed overhead bound and EVM 63/64 forwarding rule) still supplies at least `minCallGas`, or the whole spend reverts with `BadState` ([Specification §7.1](spec/spec-part-03.md#71-native-spending)).

Apply these additional gas and receipt rules ([Specification §10.5](spec/spec-part-04.md#105-client-and-contract-obligations)):

- **Native transaction `gasLimit`.** Compute the transaction gas limit using binary-search `eth_estimateGas` or the threshold formula in [Specification §7.1](spec/spec-part-03.md#71-native-spending). Never compute it as a multiple of past `gasUsed` (`gasUsed * k`), which can under-provision a call's signed `minCallGas`.
- **ERC-4337 `callGasLimit` and prefund.** Derive `callGasLimit` from the signed per-call `minCallGas` budgets and the overhead bound; `validateUserOp` checks format and signatures while `glaux.execute4337WithCallGas` enforces `minCallGas`. Without a paymaster, confirm the account's EntryPoint deposit or native balance covers the required prefund (`validateUserOp` transfers the shortfall only when anchored and ignores the call result).
- **Receipt verification.** A zero-revert receipt proves only that each call received its signed gas budget and did not bubble a revert. Inspect the transaction receipt, `Executed` log, and target contract events to confirm the intended application effect.
- **Fee estimates.** Use the [release measurement method](comparison.md#measurement-method) for the operation, signer configuration, and network shown to the user.

### Optional ERC-7579 adapter

When configuring `Glaux7579Adapter`, commit a nonzero `initPolicyHash` with a fresh random salt, including for an empty initial module list. The preimage depends on whether the account will be migrated when the adapter runs. An account is migrated when it is in `MODE_PQ` and either reached it through `MIGRA` or carries an EIP-7851 `0xef01` delegation (`GlauxActivation.migrated()`). With `initsHash = keccak256(abi.encode(inits))`:

- **Unmigrated account** (including a native `n = 0` clone): compute `initPolicyHash = keccak256(abi.encode("glaux.7579.bootstrap.v1", salt, initsHash))`. The adapter uses the `erc7579.glaux.v1` namespace.
- **Migrated account:** compute `opening = keccak256(abi.encode("glaux.7579.bootstrap.v2", salt, initsHash))`, then `initPolicyHash = keccak256(abi.encode("glaux.module.activation.v1", chainId, account, opening))`. The adapter uses the `erc7579.glaux.v2` namespace; every migrated adapter frame validates the opening stored in the shared `GlauxActivation` slot against `INIT_POLICY_SLOT` (reverting with `InvalidPolicy()` until a matching opening is stored), while `bootstrapModules(salt, inits)` both reveals that opening and performs the one-shot initial module-list bootstrap for `ns`.

For a migrated account, `salt` MUST be a fresh 256-bit random secret, distinct per account and chain. Keep it unpublished until migration is final on that chain, and never call `bootstrapModules` in the same transaction or bundle as the migration. `MIGRA` carries no chain ID while the commitment does, so a `MIGRA` replayed on another chain leaves the adapter inert there until `pqSetModule` commits that chain's own policy hash.

Complete the initial bootstrap before upgrading the core. Epoch rotation after upgrade does not reopen bootstrap.

For Falcon session operations, allowlist only a paymaster that never charges the account. When estimating with a correctly shaped dummy signature, add at least 40,000 gas to the estimated `verificationGasLimit` for reservation and ticket issuance on successful validation. Size the verifier's own gas separately if the dummy signature returns early.

Each installed fallback handler serves one selector. Mutable handlers receive the call value and reject reentrant callbacks during execution. Module installation and removal do not invoke execution hooks.

## Recovery procedure

### Keys left and what can be recovered

With a single key, nothing can be recovered: built-in recovery requires two keys of the same group ([Specification §1.3](spec/spec-part-01.md#13-non-goals)). On a hybrid account before MIGRA, two current classical keys replace lost classical keys across networks, while two reserve keys authorize MIGRA and post-quantum spending; on a native `n = 0` account, two current reserve keys act directly without MIGRA ([post-quantum design](post-quantum.md#native-pq-only-birth-n--0)).

| Keys still usable | Recovery | How |
|---|---|---|
| Two or more classical keys | yes | Before MIGRA, replace lost classical keys with `REPLACE` and deliver the signed change on each network using the published history and gas on that network. |
| One classical key and two or more reserve keys | yes | Authorize MIGRA with two keys of the post-quantum reserve (`m >= 2`); after MIGRA takes effect on a network, the account there spends only with post-quantum keys. |
| One classical key and fewer than two reserve keys | no | Neither group has two usable keys; a classical key and a reserve key cannot combine, so neither replacement nor MIGRA can be authorized. |
| No classical key and two or more reserve keys | yes | On a hybrid account, authorize MIGRA with two reserve keys (`m >= 2`). On a native `n = 0` account, skip MIGRA and spend directly with `pqSpend`. |
| Native `n = 0` account with fewer than two reserve keys | no | A native account has no classical seats to fall back on, so losing all but one reserve key loses the account. |
| Any single key alone | no | Built-in recovery requires two keys of the same group; one key alone, of any group, recovers nothing. |

### Rebuilding configuration and post-quantum state from the chain

Use the retained account address or derive it from the saved `BirthSegment`. `Configured`, `KeyChanged` and `PqChanged` have no indexed fields.

`event Discover(bytes32 indexed slotHash)` is emitted as `LOG2(0, 0, DISCOVER_TOPIC, slotHash)` with zero data bytes, where `DISCOVER_TOPIC = keccak256("Discover(bytes32)")`. `initialize` emits it `n` times, once for each active slot in ascending order, immediately after `Configured` (`+3,375` gas at `n = 3`, `+4,500` gas at `n = 4`, before stack operations). `REPLACE` and `ADD` emit it once for the incoming key immediately after `KeyChanged` (`+1,125` gas). `REMOVE`, `INIT_RESERVE`, `publishConfig`, classical spends, ERC-4337, ERC-1271, certificates, MIGRA, and every other post-quantum path never emit it ([Specification §4.6](spec/spec-part-01.md#46-derived-design-deltas)).

A holder who still controls a current classical key can therefore compute `slotHash(kind, key)` (for each key type the key may occupy, including both sibling kinds) and query `eth_getLogs` with `topics = [DISCOVER_TOPIC, slotHash]` and no address filter. This single-key lookup avoids a full-chain `Configured` `topic0` scan. Treat each emitter only as a candidate until the code, state (`ANCHORED` set and both `MODE_PQ` and `UPGRADED` clear), and history checks of [rule 12](#12-verify-discover-candidates-before-trusting-them) all pass at one fixed block `B` ([Specification §7.9](spec/spec-part-03.md#79-recovery)). A `Discover` log remains after its key is replaced or removed, reserve fingerprints are never indexed, and `Discover` logs carry no configuration data, so they are not an input to the reconstruction below. An account with `MODE_PQ` or `UPGRADED` set is never a valid discovery result; locate it through its retained address or `BirthSegment`.

Without the account address, the `BirthSegment`, or a usable classical key, finding candidates from chain history requires a full-chain `topic0` scan. Verify the emitting clone and match its configuration to the known keys before using it.

Keep two tasks apart. **Chain discovery** finds an unknown account address from logs. Key-based discovery works only for hybrid copies with both `MODE_PQ` and `UPGRADED` clear and yields only candidates. **Known-address reconstruction** starts from a retained address, `BirthSegment`, or Recovery Descriptor and rebuilds the authority of that one account. Every native `n = 0` account and every migrated or upgraded copy needs known-address reconstruction. Logs alone never authenticate a configuration. Once a module is installed (`moduleEpoch > 0`, including a module installed through `OP_SET_MODULE` while `MODE_PQ` is clear), module code running by `DELEGATECALL` can emit `Discover`, `Configured`, or `KeyChanged` from the account address. Accept a birth, an update block, or a certificate only when its signed calldata is found in a transaction the reader can parse and its signatures verify offline. The reconstructed state must also match `state()` and `pqRoot()` at the pinned block.

1. **Pin a block `B` on the chosen network.** Read `state()`, `pqRoot()`, and `module()` at block `B`, and collect all account events up to `B` on the same chain history ([Specification §7.9](spec/spec-part-03.md#79-recovery)).
2. **Reconstruct the post-quantum reserve.** Start from the initial `Configured` event emitted by `initialize` and apply each `PqChanged` event authenticated against signed calldata in chain order up to block `B` (if no `PqChanged` event exists, use the vector from `Configured`). Recompute `pqRoot` from the resulting `pqEpoch` and four-entry `keyIds` vector and verify exact 256-bit equality with `pqRoot()` at block `B`; never display or sign against a reserve vector that does not match.
3. **Reconstruct the classical configuration and pending history (hybrid accounts only).** Start from `Configured` (either from `initialize` or from a later `publishConfig` snapshot) and replay ordered `KeyChanged` events (`newSalt`, `op`, `index`, `subject`), each bound to the signed update block in its transaction calldata, to obtain the current classical slot hashes and salt. An `OP_SET_MODULE` block emits `ModuleChanged` and then `KeyChanged` with the hash of the module triple as `subject`; check the replayed module record against `module()` at `B`. A native `n = 0` account has no classical configuration; read its module record from `module()` and later `ModuleChanged` logs bound to `pqSetModule` calldata.
4. **Recover `BirthSegment` and signed blocks from calldata.** Locate the transaction that emitted the initial `Configured` event (verify that it is the real initialization transaction, not a later `publishConfig` with identical event fields) and extract `BirthSegment` from its calldata (or ERC-4337 `initCode` / `userOp.signature`) using `eth_getLogs` and `eth_getTransactionByHash`. Extract signed configuration blocks and certificates from the calldata of the transactions that emitted `KeyChanged` and `PqChanged`, then rebuild transport openings where required before replaying them on lagging networks.
5. **Handle pruned RPC logs and unpublished artifacts.** If an RPC endpoint prunes historical logs or transactions, query an archival source or another network copy that carries the same artifacts, or supply the history from a saved Recovery Descriptor, verifying everything against the target network's on-chain state. Authorizations never published on any chain cannot be reconstructed from on-chain data if their off-chain copies are lost.

### Using `publishConfig`

Follow [rule 9](#9-send-publishconfig-on-its-own) when invoking `publishConfig`:

- `publishConfig` is permissionless and emits `Configured` at most once per `(updateNonce, pqEpoch)` state on each copy (not counting the `Configured` emitted by `initialize`).
- If `publishConfig` reverts with `Duplicate`, that state is already published on that copy: read the existing `Configured` event instead of retrying.
- After a post-quantum certificate is applied inside MIGRA or while `MODE_PQ` is on — and always on a native `n = 0` account (`ROTATED` clear) — `publishConfig` reverts with `BadConfig`. Use the `pqRoot()` plus `PqChanged` reconstruction path above to read post-quantum state ([Specification §7.9](spec/spec-part-03.md#79-recovery)).

### Handling contract errors and wrapper failures

The account generates a closed set of eight custom errors; reverts from target `CALL`s are bubbled unchanged ([Specification §7.10](spec/spec-part-03.md#710-errors-and-events)).

| Result | Cause and client action |
|---|---|
| `BadEncoding` | Malformed compact grammar, trailing or missing bytes, invalid `kind`, invalid `op`, `minCallGas == 0`, or invalid proof order/length. Check serialization against [Specification §5.6](spec/spec-part-02.md#56-compact-calldata-format). |
| `BadConfig` | Commitment mismatch, `pqRoot` mismatch (including a `pqSpend` carrying a stale `PqOpening` after certificate delivery), invalid `INIT_RESERVE` transition, null secp256k1 key, or `publishConfig` after a certificate applied inside MIGRA or while `MODE_PQ` is on. Refresh on-chain state, check for missing prior updates, and rebuild transport openings only if the original authorization still applies ([Specification §6.3](spec/spec-part-02.md#63-deferred-post-quantum-certificate), [Specification §7.9](spec/spec-part-03.md#79-recovery)). |
| `BadAuth` | Invalid signature, duplicate key material between voters, wrong digest family or per-slot vote, or old post-quantum spend signatures submitted with the current opening after certificate delivery ([Specification §5.7](spec/spec-part-02.md#57-signature-domains), [Specification §10.4](spec/spec-part-04.md#104-limits-and-qualification-gates)). Refresh state and re-sign if the signed root or digest changed. |
| `BadState` | Account not `ANCHORED`, `LOCK` active, wrong mode (`MODE_PQ` / `UPGRADED`), `minCallGas` guard tripped before a `CALL`, or SLH-DSA verifier infrastructure failure. Inspect `state()`, verify verifier availability, and recalculate gas budgets ([Specification §7.1](spec/spec-part-03.md#71-native-spending), [Specification §7.10](spec/spec-part-03.md#710-errors-and-events)). |
| `Expired` | `block.timestamp > validUntil` or a zero expiry on a spend. A zero upgrade expiry returns `BadEncoding`. Build a fresh authorization with an appropriate expiry ([Specification §5.7](spec/spec-part-02.md#57-signature-domains)). |
| `Overflow` | Counter at its maximum (`nonce` `2^40 - 1`, `updateNonce` `2^16 - 1`, `pqEpoch` or upgrade epoch `2^32 - 1`). `pqSetModule` instead reports `BadState` at the maximum module epoch. Stop submitting on the exhausted path ([Specification §5.4](spec/spec-part-02.md#54-state-word)). |
| `Duplicate` | Duplicate classical key material at creation or `REPLACE`/`ADD` (including across sibling types), or a second `publishConfig` for an already-published state. For creation or key change, choose distinct keys; for `publishConfig`, read the existing `Configured` event ([Specification §5.8](spec/spec-part-02.md#58-atomic-creation-with-full-proofs), [Specification §7.4](spec/spec-part-03.md#74-key-replacement-and-deferred-delivery), [Specification §7.9](spec/spec-part-03.md#79-recovery)). |
| `NoModule` | Unknown non-empty calldata at any call value when the account is not anchored, no admissible module is installed (by `OP_SET_MODULE`, MIGRA, native birth, or `pqSetModule`), `LOCK` is set on a non-self call, the module code hash does not match, or the module code starts with the delegation prefix `0xef01` on `v0.15.0`. Check `MODE_PQ`, deployed module code, its first two bytes, and code hash; fall back to `glaux.pqSpend` when applicable ([Specification §5.9](spec/spec-part-02.md#59-receiving-assets), [Specification §6.5](spec/spec-part-02.md#65-spending-after-migra), [Specification §7.2](spec/spec-part-03.md#72-erc-4337-spending)). |
| ERC-4337 `validationData = 1` or ERC-1271 `0xffffffff` | Wrapper normalized an invalid payload, bad state, bad signature, or backend failure without reverting (except frame OOG or ABI dispatch errors). For ERC-4337, treat validation and execution separately: an expired non-zero `validUntil` is returned packed for EntryPoint to reject, and execution can still fail after validation if an earlier operation in the bundle changes keys or triggers MIGRA ([Specification §7.2](spec/spec-part-03.md#72-erc-4337-spending), [Specification §7.3](spec/spec-part-03.md#73-message-signatures)). |

## Optional Independent Exit Profile and recovery descriptor

This optional client profile defines concrete practices for wallets that offer independent exit without changing any contract rule or acting as a certification ([evidence](evidence.md)):

- **Disjoint exit quorum (`C+D`).** Enroll four classical keys where at least two keys (`C` and `D`) live outside the everyday device and cloud sync account, and avoid relying on platform passkeys tied to a single relying-party domain for `C+D` (prefer `P256_RAW`, `SECP256K1_RAW`, `SECP256K1_EIP712`, or qualified roaming FIDO2 keys via CTAP; see [verification matrix](evidence.md#verification-matrix)). Flag any setup where two keys can sign from one unlocked device or sync account as a single operational compromise domain.
- **Publish before retiring.** Never erase or retire a superseded classical or post-quantum signer until the replacement update is both stored outside the devices and published on at least one durable network.
- **Versioned recovery descriptor.** Export a non-secret, versioned descriptor alongside `BirthSegment`: protocol version, deployment manifest reference, clone address, creation network/block/transaction hash, ordered `BirthSegment` and signed-update references, and per-network block hash, `updateNonce`, `pqEpoch`, configuration commitment and `pqRoot` at that block. Keep per-signer invocation metadata (`rpId`, credential handles, derivation paths) separate from public broadcasts because combining them leaks account correlation. A reference non-secret prototype schema (`glaux.recovery-descriptor.v1`) and standalone CLI (`scripts/recovery/cli.py`, covering `validate-descriptor`, `inspect`, `export-descriptor`, `discover`, `plan-exit`, and `sign-update` without importing `scripts/oracle/`) are exercised across two local Anvil instances in `scripts/recovery/tests/test_e2e_anvil.py`. Before any signer runs, `sign-update` records the update intent, keyed by account and `updateNonce`, in the account-scoped XDG state journal by default (`glaux/sign-journals/<0x-account>.json` under `XDG_STATE_HOME`). Supply `--journal` for an explicit path and `--sdk-journal` to cross-check the SDK journal before signing. With `--rpc`, `sign-update` checks the live nonce and new module runtime at one pinned block. [Cross-format journal checks](sdk.md#cross-format-journal-checks) It refuses to sign a different update at the same `updateNonce`, and the key carries no chain id because the configuration digest carries none. This prototype uses local software signers on test-world deployments only and does not replace real-device or public-network qualification.
- **Interchangeable journals.** Support importing and exporting the client journal across independent implementations. If two clients cannot verify a shared history prefix, halt configuration signing rather than risking equivocation on `updateNonce` or `pqRoot`.
- **Usable post-quantum reserve vs capability.** Place reserve keys outside the everyday phone and cloud stack wherever possible, and label in the UI whether the account has fewer than two fingerprints (`no PQ authority`), two unverified fingerprints (`reserved capability`), or two or more verified usable keys (`usable PQ quorum`).

## What the user must be warned about

Wallets integrating glaux must surface the following warnings clearly before the corresponding user action:

- **Release status.** Show the user the current release status from [README.md#status](../README.md#status) before any deposit.

- **Single-fingerprint reserve replacement (all three outcomes).** Before every `INIT_RESERVE` that starts from `m = 1` and adds a single fingerprint `K'` beside the existing fingerprint `K`, warn the user regardless of what the client believes about `K` ([Specification §7.5](spec/spec-part-03.md#75-device-replacement)):
  1. If `K` remains available, `[K, K']` reaches post-quantum authority, but removing `K` later requires a certificate signed by both `K` and `K'` that installs at least two replacement fingerprints (so a third post-quantum key is needed); `K` must not be retired until that certificate is signed and preserved ([Specification §7.5](spec/spec-part-03.md#75-device-replacement)).
  2. If `K` is lost or retired while the reserve is `[K, K']`, no pair can sign, certificates and `MIGRA` become permanently impossible, and `INIT_RESERVE` is closed forever because `m = 2`; classical spending still works, but regaining post-quantum protection requires opening a new account ([Specification §7.5](spec/spec-part-03.md#75-device-replacement)).
  3. If `K` is already lost or about to be retired while `m = 1`, do not add just one fingerprint; the only way to preserve post-quantum authority on that account is a single `INIT_RESERVE` adding at least two available fingerprints at once (`1 -> 3` or `1 -> 4`), followed by a certificate to remove `K` ([Specification §7.5](spec/spec-part-03.md#75-device-replacement)).
- **Two-fingerprint reserve fragility and low-reserve exposure.** With exactly two fingerprints, losing one post-quantum key permanently loses post-quantum authority; prefer three or more fingerprints where possible. While an account has zero or one fingerprint, two compromised classical keys can add their own fingerprints via `INIT_RESERVE` and take over or block post-quantum authority ([Specification §10.4](spec/spec-part-04.md#104-limits-and-qualification-gates)).
- **Device wipe and lagging networks.** Replaced classical keys and old reserve fingerprints stay valid on any lagging network until the signed change or certificate is delivered there; glaux has no instant remote revocation. Warn before erasing a device if an old key is one of only two usable keys on an outdated copy, or if unpublished authorizations have not been saved outside the device ([Specification §7.5](spec/spec-part-03.md#75-device-replacement)).
- **Classical break before MIGRA and no automatic alarm.** Being post-quantum ready from day one means SLH-DSA fingerprints are committed in the address from creation and the holder can switch to post-quantum keys via MIGRA without a server or an address change; it does not make the account quantum-resistant before MIGRA ([post-quantum](post-quantum.md)). Until MIGRA lands on each network, ordinary spending uses classical signatures and anyone who breaks them first can spend and rotate classical keys. MIGRA is a network-by-network race with no automatic alarm ([Specification §6.4](spec/spec-part-02.md#64-migra)).
- **ERC-1271 off-chain signatures.** An ERC-1271 signature authorizes an action under two keys and leaves no nonce trace on chain; never present it as a harmless sign-in click ([Specification §7.3](spec/spec-part-03.md#73-message-signatures)).
- **ERC-4337 cost ceiling.** Show the user the absolute maximum fee exposure before signing a user operation ([Specification §10.5](spec/spec-part-04.md#105-client-and-contract-obligations)).
- **Shared `chainId` networks.** Replay isolation is not guaranteed between networks or forks that reuse the same `chainId` ([Specification §5.7](spec/spec-part-02.md#57-signature-domains)).
- **Post-quantum module power.** An optional module, whether committed at native birth, installed by MIGRA or `pqSetModule`, or installed before MIGRA through `OP_SET_MODULE`, executes via `DELEGATECALL` with full access to account storage. Install only audited, hash-verified contracts that pass the live `checkModuleCode` checks ([Specification §6.5](spec/spec-part-02.md#65-spending-after-migra)).
- **Opt-in ERC-7579 module risk and `O(1)` kill-switch.** Enabling `Glaux7579Adapter` grants delegated execution and outgoing call authority. A buggy or malicious module can spend funds until revoked. Every delegated module frame is checked on return by the **8-slot core frame guard** (`_moduleFrameFault`). Any change to the eight core-guarded storage slots (state word, post-quantum root, module and scheme records, published-configuration key, and initialization policy) outside the transitions allowed by [Specification §5.10](spec/spec-part-02.md#510-dispatch-and-standard-interfaces) reverts the whole call. The holder retains an **`O(1)` kill-switch**. A quorum-signed epoch rotation or module revocation cuts off module authority on each network where it is delivered. Lagging networks keep the old module until delivery. A fresh `initPolicyHash` for the new activation orphans adapter state pre-written for a future epoch. On a copy whose core has been replaced (`UPGRADED`), the replacement core preserves `INIT_POLICY_SLOT`, so only the epoch rotation applies there.
- **Native `n = 0` PQ-only discovery and offline verification.** Accounts created with `n = 0` have zero classical slots and emit no `Discover` logs. Retain the account address or `BirthSegment` outside the signing devices. Key-based discovery excludes copies with `MODE_PQ` or `UPGRADED` set. Always verify the counterfactual `CREATE2` address and all birth proofs offline with `python3 -I -S scripts/tools/verify_address.py --proofs all` before depositing funds.

For the public references behind these safeguards, see [client safeguards](primitives.md#22-client-safeguards).

See also [primitives](primitives.md), [keys and signatures](keys-and-signatures.md), [multichain](multichain.md), [post-quantum](post-quantum.md), [threat model](threat-model.md), [glossary](glossary.md), and [milestones](milestones.md).
