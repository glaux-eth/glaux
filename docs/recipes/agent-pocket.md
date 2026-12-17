# Agent Pocket recipe

An Agent Pocket gives an autonomous agent, a bot, or a hot automation key a bounded daily spending allowance on an existing hybrid glaux account before `MIGRA`. The holder's two-of-three or two-of-four classical core keeps sovereign control: two core keys can always spend around the pocket, freeze it, rotate the agent key, or revoke the whole module in one signed configuration change.

The recipe changes nothing in the frozen core (`GlauxAccount`, `GlauxCold`, `GlauxChecks`, `GlauxEntry`, `GlauxSlhVerifier` and the pinned software P-256 verifier). It uses two existing opt-in contracts from `src/modules/`:

- **Path A (recommended):** [`GlauxClassicalPolicyModule`](../../src/modules/GlauxClassicalPolicyModule.sol), installed directly in the account's module record.
- **Path B (ERC-7579):** [`GlauxClassicalPolicyValidator`](../../src/modules/GlauxClassicalPolicyValidator.sol), installed as both validator and hook inside [`Glaux7579Adapter`](../../src/modules/Glaux7579Adapter.sol) `1.1.0`.

**Scope.** Both contracts are experimental, off by default, unaudited, and listed with `canonical: false` in `codehash.lock`. No network is qualified and no canonical deployment exists. Read the [release status](../../README.md#status) and the [security policy](../../SECURITY.md) before any use. A module runs by `DELEGATECALL` with full access to account storage ([Specification §6.5](../spec/spec-part-02.md#65-spending-after-migra)).

## Choose a path

| Dimension | Path A: `GlauxClassicalPolicyModule` | Path B: `GlauxClassicalPolicyValidator` |
| --- | --- | --- |
| Installation | `OP_SET_MODULE = 5` names the module itself | `OP_SET_MODULE = 5` names `Glaux7579Adapter`; then install the validator as type `1` and type `4` |
| Agent and guardian key kinds | `1` (`P256_RAW`), `2` (`P256_WEBAUTHN`), `3` (`SECP256K1_RAW`). No kind `4`. | `1` to `4` (adds `SECP256K1_EIP712`). Operating and guardian material must differ. |
| Role byte `sig[0]` | `ROLE_OPERATING = 0`, `ROLE_GUARDIAN = 1` | operator `0x01`, guardian `0x02`, after the 60-byte adapter prefix |
| Rolling window | `WINDOW = 86_400` s, `RING = 16` entries per row | 86,400 s, 8 entries per row, at most 32 rule rows |
| Calls per operation | `MAX_CALLS = 8` | 8 |
| Delay and expiry | `MIN_DELAY = 1 hours` to `MAX_DELAY = 30 days`, expiry `1` s to 30 days, fixed at deployment | same bounds, changeable by the core through `setDelayConfig` |
| Queued (large) transfer | any non-zero payee, on an asset that has an asset row | asset row and a counterparty row are both required |
| Freeze | takes effect during `validateUserOp`; `approve(spender, 0)` and `cancelLargeSpend` still pass while frozen | takes effect in `preCheck` or through the relayable `guardianEmergencyFreezeDirect`; every operator UserOperation then fails validation, revocations included |
| ERC-4337 nonce | ordinary EntryPoint v0.7 nonce | `address(uint160(op.nonce >> 96))` must equal the validator address |
| Best fit | a standalone pocket with the smallest calldata | composition with other ERC-7579 modules, a kind `4` guardian, or a guardian freeze without EntryPoint |

The walkthrough uses Path A. [Path B](#path-b-glauxclassicalpolicyvalidator-erc-7579) lists only the differences.

## Constraints to show the holder first

1. **Strict call allowlist.** A policy spend accepts only a native ETH transfer (empty call data) or a 68-byte ERC-20 `transfer(address,uint256)` (`0xa9059cbb`) or `approve(address,uint256)` (`0x095ea7b3`) with `value == 0` to a target that has code. On Path A, the token must return nothing or a 32-byte `1`. Path B delegates execution to `Glaux7579Adapter`, which does not inspect ERC-20 return values. Router, swap, bridge, and any other call reverts `UnsupportedCall`. No call may target the account itself or a zero counterparty.
2. **Zero-first approvals and a full-day revocation tail.** A non-zero `approve` requires a zero on-chain allowance and no active reservation, or it reverts `ApprovalOutstanding`. The approved amount stays reserved in both rings until `approve(spender, 0)`. At revocation the reservation turns into an ordinary debit stamped with the revocation time, so the full approved amount keeps counting against the cap for 24 hours afterward.
3. **Ring saturation.** Each row holds at most 16 live debits per 24 hours on Path A and 8 on Path B. Frequent micro-payments can exhaust the slots before the value cap and revert `WindowFull`.
4. **No message signing.** `GlauxClassicalPolicyModule.isValidSignature` and `GlauxClassicalPolicyValidator.isValidSignatureWithSender` both return `0xffffffff`. The agent cannot sign Permit2, ERC-1271, or other off-chain authorizations.
5. **A module freeze does not freeze the core.** Two current classical keys can always spend through the core, with or without the pocket. Keep every core key, and especially the independent exit pair, off the agent host. See [custody profiles](../client-guidance.md#custody-profiles).
6. **Per-network scope.** Installation, keys, caps, queue, freeze, and token allowances apply only on the network where they were delivered. A lagging network keeps its previous module record until the configuration change arrives there ([Specification §7.4](../spec/spec-part-03.md#74-key-replacement-and-deferred-delivery)).
7. **A pre-`MIGRA` pocket.** `GlauxClassicalPolicyModule` requires `ANCHORED | ROTATED` set and `MODE_PQ | UPGRADED` clear, so it never runs after `MIGRA` or on a native `n = 0` account. On either path, `MIGRA` writes its own module record and bumps the module epoch, and a later `OP_SET_MODULE` bumps it too. Each bump drops every pocket key, rule, window, queued spend, and freeze. ERC-20 allowances remain on the token contracts.
8. **Path A allows uncapped delayed transfers.** The agent key alone can use `proposeLargeSpend` to queue a transfer of the full balance of any asset with a configured row to any payee, including unlisted payees. The agent can execute it after `DELAY` (at least one hour). Freeze the pocket or cancel the queued transfer before execution to stop it.

## Path A walkthrough

### Step 1: Deploy or pin the module

```solidity
struct ClassicalPolicyConfig {
    address p256Verifier;    // runtime code hash must equal G.P256_SOFT_HASH
    uint256 maxFeeWei;       // > 0; per-operation fee ceiling for self-funded operations
    uint256 maxPeriodFeeWei; // >= maxFeeWei and <= type(uint192).max; rolling fee budget
    uint256 delay;           // [1 hours, 30 days]; queue delay
    uint256 expiry;          // [1, 30 days]; execution window after the delay
}

constructor(ClassicalPolicyConfig memory config)
```

The constructor reverts `InvalidConfig` outside these bounds and probes the P-256 precompile at `0x100`, falling back to the pinned software verifier. The parameters are immutable, so a different delay or fee budget needs a new deployment and a new `OP_SET_MODULE`.

Before signing, read `eth_getCode(module)` from an independent endpoint on every target network. Run the SDK helper `checkModuleCode` from `sdk/src/commitment.ts` on the deployed code. It rejects empty code, any `0xef01` prefix, EOF magic `0xef00`, executable `SELFDESTRUCT`, `CALLCODE`, and unpinned `DELEGATECALL`, and returns the code hash to sign. Compare that hash with the expected runtime hash. See [rule 11](../client-guidance.md#11-check-module-code-before-signing-op_set_module-migra-or-pqsetmodule).

### Step 2: Activate with `OP_SET_MODULE`

- Two current classical core keys sign one `OP_SET_MODULE = 5` update block naming `(module, moduleCodeHash, initPolicyHash)`. Kind `4` voters sign the readable `GlauxModuleConfigVote` struct, which the client must display.
- `GlauxClassicalPolicyModule` does not read `initPolicyHash`. The repository tests activate it with `bytes32(0)`. For a non-zero module the core only requires a code hash that is neither zero nor `keccak256("")`.
- Deliver the block on its own through `SEL_CONFIG` (`bytes4(keccak256("glaux.config"))`). `SEL_UPDATE_SPEND` rejects an `OP_SET_MODULE` block with `BadEncoding`.
- The block consumes one `updateNonce`. Journal it before signing and deliver it in order on every network where the pocket should work ([client guidance](../client-guidance.md#ordered-delivery-and-transport-reconstruction)).

Every persistent pocket word is stored under `keccak256(abi.encode(tag, account, moduleEpoch, a, b))`, so each epoch bump starts from an empty pocket.

### Step 3: Configure keys, caps, and payees with core self-calls

Each admin function reverts `Unauthorized` unless `msg.sender == address(this)`, which means the call must come from a two-key core spend whose call targets the account itself. Both the native `glaux.spend` path and a classical ERC-4337 batch through `glaux.execute4337WithCallGas` can carry these self-calls.

```solidity
// Agent (operating) key and optional guardian. An all-zero guardian means no guardian.
// kind 1 = P256_RAW, 2 = P256_WEBAUTHN (x, y); kind 3 = SECP256K1_RAW (address in the low 160 bits of x, y = 0).
// Advances authorityGeneration, which drops every queued large spend and every outstanding ticket.
function setPolicyKeys(ClassicalKey calldata operating, ClassicalKey calldata guardian) external;

// Rolling 24-hour aggregate cap of an asset across all counterparties.
// address(0) is native ETH; an ERC-20 asset must have code; cap <= type(uint192).max; 0 removes the row.
function setAssetRule(address asset, uint256 cap) external;

// Rolling 24-hour cap of one payee or spender for that asset. recipient != address(0); 0 removes the row.
function setRecipientAllowlist(address asset, address recipient, uint256 cap) external;
```

An immediate spend needs both the asset row and the `(asset, counterparty)` row and debits both. Lowering a cap below the live total refuses every debit until entries expire.

Example pocket for an agent that pays one API provider and tops up one gas relayer:

| Call | Effect |
| --- | --- |
| `setPolicyKeys(agentKey, guardianKey)` | Agent key on the agent host; guardian key on a separate device. |
| `setAssetRule(address(0), 0.2 ether)` | At most 0.2 ETH per rolling 24 hours in total. |
| `setRecipientAllowlist(address(0), relayer, 0.2 ether)` | The relayer may receive all of it. |
| `setAssetRule(usdc, 500e6)` | At most 500 USDC per rolling 24 hours in total. |
| `setRecipientAllowlist(usdc, apiProvider, 300e6)` | The API provider may receive up to 300 USDC of it. |

Read the result back from the account address with `policyState()`, `policyKey(role)`, and `dailyCap(asset, counterparty)`.

### Step 4: Let the agent submit bounded operations

The agent sends ERC-4337 v0.7 UserOperations to EntryPoint `0x0000000071727De22E5E9d8BAf0edAc6f37da032`:

- `op.sender` is the account, `op.initCode` is empty, and `op.nonce` is an ordinary EntryPoint nonce.
- `op.callData = abi.encodePacked(GlauxClassicalPolicyModule.executeUserOp.selector, action)`, where `action` is ABI call data for one function of `IGlauxClassicalPolicyActions`:

| Action | Rule |
| --- | --- |
| `spend(ClassicalCall[] calls)` | Immediate capped spend of 1 to 8 calls. Each call debits the aggregate ring and the `(asset, counterparty)` ring. |
| `proposeLargeSpend(ClassicalCall[] calls)` | Queues transfers above the caps or to payees without a counterparty row. Transfers only, asset row required. `id = op.nonce`, `eta = block.timestamp + DELAY`. |
| `executeLargeSpend(uint256 id, ClassicalCall[] calls)` | Executes the queued batch inside `[eta, eta + EXPIRY]` if `keccak256(abi.encode(calls))` matches. Uncapped, transfers only, no ring debit. |
| `cancelLargeSpend(uint256 id)` | Takes effect during validation. Operating key or guardian. |
| `emergencyFreeze()` | Takes effect during validation. Operating key or guardian. Bypasses every fee ring. |

The guardian may sign only `cancelLargeSpend` and `emergencyFreeze`; any other action signed by the guardian reverts `Unauthorized`.

**Digest.** Call `operationDigest(op, validAfter, validUntil)` on the account address, never on the module address: the view reads the account's module record and reverts `NoModule` elsewhere. The digest is EIP-712 with domain `EIP712Domain(string name,string version)`, `name = "GlauxClassicalPolicy"`, `version = "1"`, over:

```text
ClassicalPolicyOperation(address account,uint256 chainId,address module,uint32 moduleEpoch,
  uint256 authorityGeneration,uint256 nonce,bytes32 callDataHash,bytes32 gasHash,uint48 validAfter,
  uint48 validUntil,bytes32 paymasterHash)
```

`gasHash = keccak256(abi.encode(accountGasLimits, preVerificationGas, gasFees))` and `paymasterHash = keccak256(paymasterAndData)`. The interval needs `validUntil != 0`, `validAfter <= validUntil`, and `validUntil - validAfter <= 86_400`. The SDK builds the same digest offline: see `buildClassicalPolicyOperation`, `classicalPolicyDigest`, and `encodeClassicalPolicySignature` in `sdk/src/classicalPolicy.ts`.

**Signature.** `op.signature = role (1 B) || validAfter (6 B) || validUntil (6 B) || proof`:

- kind `3`: 64-byte EIP-2098 `r || vs` over the digest;
- kind `1`: 64-byte `r || s` over the digest;
- kind `2`: `r || s || adLen (1 B) || authenticatorData || clientDataFields`, with user presence and user verification flags (`0x05`) set.

**Fees.** A self-funded operation must fit `MAX_FEE_WEI`, and regular operations share a rolling `MAX_PERIOD_FEE_WEI` budget over 16 entries. Each role's cancellations use a separate budget. A non-zero paymaster address (at least 52 bytes of `paymasterAndData`) pays instead and uses no fee ring.

### Step 5: Respond to an incident

| Situation | Response |
| --- | --- |
| Agent misbehaves or its key leaks | Guardian or agent key sends an `emergencyFreeze()` UserOperation, or the core self-calls `emergencyFreeze()`. Spends (except `approve(spender, 0)` on an asset with a row), proposals, and queued executions stop. |
| Suspicious queued transfer | Guardian or agent key sends `cancelLargeSpend(id)` before `eta`, or the core self-calls `cancelLargeSpend(id)`. |
| Rotate the agent | The core self-calls `setPolicyKeys(newAgent, guardian)`. The new authority generation drops the queue and every outstanding ticket. |
| Lift a freeze | Only the core self-calls `unfreeze()`. |
| Remove the pocket (`O(1)` kill switch) | Two core keys sign `OP_SET_MODULE = 5` with `module = address(0)`, code hash `0` and `initPolicyHash = 0`, delivered through `SEL_CONFIG` on every network. |
| Outstanding approvals | Allowances live on the token contracts and survive freeze, rotation, and removal. Revoke them with `approve(spender, 0)` from the pocket, or from a core spend after removal. |

A compromised guardian can only freeze the pocket or cancel queued transfers; it cannot move funds. Two compromised core keys can do everything the holder can, so the pocket does not replace an independent exit pair ([Specification §5.10](../spec/spec-part-02.md#510-dispatch-and-standard-interfaces), [threat model](../threat-model.md)).

## Path B: `GlauxClassicalPolicyValidator` (ERC-7579)

Use Path B only when the account already runs, or needs, `Glaux7579Adapter`. Keep the [ERC-7579 safeguards](../client-guidance.md#15-keep-erc-7579-off-by-default-and-expose-the-o1-kill-switch) in force.

1. **Adapter.** Activate `Glaux7579Adapter` with `OP_SET_MODULE = 5` and a non-zero `initPolicyHash = keccak256(abi.encode("glaux.7579.bootstrap.v1", salt, keccak256(abi.encode(inits))))` with a fresh random salt ([optional ERC-7579 adapter](../client-guidance.md#optional-erc-7579-adapter)).
2. **Install twice in one namespace.** Install `GlauxClassicalPolicyValidator` as type `1` with `0x01 || abi.encode(ValidatorInit)` and as type `4` with `0x04 || abi.encode(HookInit)`, either through `bootstrapModules(salt, inits)` or `installModule`. `ValidatorInit` carries `PolicyKey operatingKey`, `PolicyKey guardianKey`, `uint128 maxOpFeeWei`, `uint208 opPeriodFeeCapWei`, and `uint208 guardianPeriodFeeCapWei`. `PolicyKey` is `(uint8 kind, bytes material)` with 64 bytes of P-256 `x || y` for kinds `1` and `2`, or a 20-byte address for kinds `3` and `4`. `HookInit` carries `uint48 delay`, `uint48 expiry`, and 1 to 32 `AssetRuleInput(asset, counterparty, uint192 dailyCap)` rows, strictly sorted by `(asset, counterparty)` with each asset's aggregate row (`counterparty == address(0)`) first.
3. **Core administration.** The account must call the validator directly with `G.LOCK` set, which holds during a native two-key `glaux.spend` or `updateAndSpend`. The classical ERC-4337 path does not set `G.LOCK`. Functions: `setOperatingKey(PolicyKey)`, `setGuardianKey(PolicyKey)`, `setFeeCaps(uint128,uint208,uint208)`, `setPaused(bool)`, `setAssetRule(address,address,uint192)` (non-zero cap; a counterparty row needs its aggregate row), `removeAssetRule(address,address)`, `setDelayConfig(uint48,uint48)`, `unfreeze()`, `rootEmergencyFreeze()`, `rootCancelLargeSpend(uint256)`.
4. **UserOperations.** `op.callData` is the adapter's wrapped `executeUserOp` form of `execute(mode, data)`. The policy accepts only default (non-try) single and batch execution modes. Target checks revert with `SelfTarget` or `ForbiddenTarget` for the account itself and with `ForbiddenTarget` for the adapter or an installed module. For a fallback handler, the check uses the call selector. See [validation and execution envelopes](../erc7579-interop.md#validation-and-execution-envelopes).

   `op.signature = validator[20] || namespace[32] || adapterGeneration[8] || role (1 B) || validAfter (6 B) || validUntil (6 B) || keyMaterial || curveSig`. Read `namespace` and `adapterGeneration` for the 60-byte adapter prefix by calling `validatorContext(validator)` on the account. `keyMaterial` is 64 bytes for kinds `1` and `2` and 20 bytes for kinds `3` and `4`. `curveSig` uses the core curve signature format (`r || s` or `r || vs`, or `adLen (1 B) || authenticatorData || cfLen (2 B) || clientDataFields || r || s` for kind `2`).

   The signed struct is `ClassicalPolicyOp(address module,uint256 chainId,address account,bytes32 namespace,uint64 generation,uint8 role,bytes32 userOpHash,uint48 validAfter,uint48 validUntil)`. The `generation` field in this struct and in `ClassicalPolicyDefense` is the validator's own key generation (`vs.generation`). Kinds `1` to `3` sign `keccak256(0x19 || 0x00 || account || structHash)`. Kind `4` signs the struct hash under the account's chainless `"Glaux"` EIP-712 domain.
5. **Policy actions** target the validator's `SENTINEL` contract (`IClassicalPolicySentinel`): `emergencyFreeze()`, `cancelLargeSpend(uint256)`, `proposeLargeSpend(uint256 id, bytes32 callsHash)`, and `claimLargeSpend(uint256 id)` as the first call of a batch whose remaining calls are the queued legs, with `callsHash = keccak256(abi.encode(legs))`.
6. **Guardian defense without EntryPoint.** Anyone can relay `guardianEmergencyFreezeDirect(account, ns, validUntil, keyMaterial, sig)` or `guardianCancelLargeSpendDirect(account, ns, id, validUntil, keyMaterial, sig)`. Both take a `uint40 validUntil`. The guardian signs `ClassicalPolicyDefense(address module,uint256 chainId,address account,bytes32 namespace,uint64 generation,bytes4 action,uint256 id,uint40 validUntil)` using the same key-kind digest rules as in item 4. Set `action = emergencyFreeze.selector` and `id = 0` for a freeze. Set `action = cancelLargeSpend.selector` and `id` to the queued spend ID for a cancellation. Each signed defense is single-use.

## Holder checklist

- [ ] Module runtime hash verified with `checkModuleCode` on every target network.
- [ ] `OP_SET_MODULE` journaled before signing and delivered through `config`, never inside `updateAndSpend`.
- [ ] Agent host holds only the operating key. Guardian and every core key live elsewhere.
- [ ] Holder display shows each asset cap, each payee cap, the delay and expiry, and the guardian's powers.
- [ ] Freeze, cancellation, `unfreeze`, and module removal rehearsed on a test network.
- [ ] Approvals revoked with `approve(spender, 0)` before the pocket is retired.

Use the [survival simulator](../survival-simulator/index.html) to rehearse what an agent-key leak, a guardian loss, or a core-key loss means for the whole account.

## Verify locally

```sh
forge test --offline --match-path test/modules/GlauxClassicalPolicyModule.t.sol
forge test --offline --match-path test/GlauxClassicalPolicyValidator.t.sol
forge test --offline --match-path test/GlauxClassicalPolicyValidatorSecurity.t.sol
```

Repeat with `FOUNDRY_CONFIG=foundry.osaka.toml` for the Osaka profile. See also [glossary](../glossary.md#glauxclassicalpolicymodule), [ERC-7579 interoperability](../erc7579-interop.md), and [client guidance](../client-guidance.md).
