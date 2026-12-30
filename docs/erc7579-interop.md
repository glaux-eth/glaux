# ERC-7579 module interoperability

Glaux accounts can opt into the ERC-7579 adapter.
A first installation uses the standard ERC-7579 module callbacks and the
module's own initialization data. The account must authorize
`installModule(typeId, module, initData)` as a self-call. The adapter checks the
module type, pins its runtime code hash, and checks the registry if one is
configured. Query installation with an empty context for types 1, 2, and 4.
A signed compact self-call holds the account lock during installation.
Modules that call back into adapter-routed methods from `onInstall` need an
installation path that works under that lock. [Adapter source](../src/modules/Glaux7579Adapter.sol)

| Module pattern | First installation | Conventions and limits |
| --- | --- | --- |
| Ownable validator (type 1) | Standard lifecycle and validator ABI. The harness covers one EOA with `abi.encode(uint256(1), owners)`. | The client adds the Glaux envelope and selects the validator in the UserOperation nonce. ERC-1271 uses a separate envelope. |
| Ownable executor (type 2) | Standard lifecycle and `executeFromExecutor` ABI. The harness uses a packed owner address and checks ownership in the executor. | Single and batch `CALL` work. The account rejects itself as a target and rejects calldata starting with `onInstall`, `onUninstall`, or `setInstallContext` selectors. |
| Cold-storage policy hook (type 4) | Standard hook ABI for one global hook in the current namespace. The reference filters targets before execution and enforces a minimum ETH reserve afterward. | Use the adapter's execution callback inputs. Module lifecycle calls and native compact spends do not pass through these execution hooks. The upstream ColdStorageHook's timelocks, asset rules, and additional module roles need separate integration and verification. |
| `GlauxClassicalPolicyValidator` (types 1 and 4) | Install as an ERC-7579 validator and hook in `Glaux7579Adapter`. | The hook enforces freezes for adapter-mediated execution. |
| `GlauxStarkDailyValidator` (type 1) | Install as an ERC-7579 validator with the adapter’s configured aggregator pin. | The validator checks enrolled signer IDs and the threshold before returning the aggregator. |
| `GlauxDefiSessionValidator` (types 1 and 4) | Install as both an ERC-7579 validator (`0x01`) and execution hook (`0x04 \|\| abi.encode(guardian)`) in the same `Glaux7579Adapter` namespace. | Occupies the adapter's single hook slot; enforces `(target, selector)` allowlists, ETH and call caps, and guardian `emergencyFreeze`. See [DeFi session keys](defi-sessions.md). |
| `GlauxCoa7579Validator` (type 1) | Install as a namespace-aware validator in `Glaux7579Adapter` with the domain universe root, domain count, blocking floor, policy mode, `uint96 maxOpFeeWei`, and initial signer roster, in that order. Deployment pins the adapter and the external policy verifier. | Validates only single-call rotation UserOperations with separate incumbent quorum signatures for the rotation and the UserOperation. The low 32 bits of the nonce key must be zero. ERC-1271 returns failure. |
| Namespace-aware validator (type 1) | Standard validator ABI plus the Glaux install and live context interfaces. | The same address can be installed again with state and authorization scoped to the current account, namespace, and generation. |

For self-funded CoA rotations, `maxOpFeeWei` caps the sum of the verification,
call, and pre-verification gas limits multiplied by `maxFeePerGas`. A zero cap
requires either `maxFeePerGas == 0` or paymaster sponsorship. Paymaster data, when
present, must be at least 52 bytes and start with a nonzero paymaster address.

## Validation and execution envelopes

- **UserOperation signature** — `validator[20] || namespace[32] || generation[8] || innerSignature`.
  Read the namespace and generation from `validatorContext(validator)` and
  encode the generation as a packed big-endian `uint64`. The adapter strips
  exactly 60 bytes before invoking the validator. For every non-chargeable
  validator, whether generic or namespace-aware,
  `address(uint160(op.nonce >> 96))` must equal `validator`. Within the
  ERC-4337 nonce, the validator address occupies the high 160 bits, followed
  by 32 bits of free key space and the low 64-bit sequence. Only validators
  that report `IFalconSessionChargeable` through ERC-165 at installation
  (such as `FalconSessionValidator` and `GlauxDefiSessionValidator`)
  instead require `op.nonce >> 64 == 0` and a 32-byte session ID after the
  60-byte prefix. `GlauxCoa7579Validator` uses the address-based nonce with
  zero in the 32-bit free key space and its quorum signatures directly
  after the prefix. Use the validator's own signing rules for the inner
  signature. The in-repository OwnableValidator reference signs the EIP-191
  personal-message digest of the EntryPoint's UserOperation hash.
- **Aggregated validation** — Adapter `1.1.0` accepts a validator's aggregator
  address only while its runtime code matches the pin set by an account
  self-call to `setAggregator`. A zero hash revokes the pin. The adapter
  preserves both validity bounds and rechecks authorization when consuming
  the ticket. The [STARK integration test](../test/modules/Glaux7579AdapterAggregator.t.sol)
  uses a mock validator. `GlauxStarkDailyValidator` implements the real ERC-7579
  STARK validator path. The three spending modules `GlauxClassicalPolicyModule`,
  `GlauxPqDailyModule` and `GlauxPqPolicyModule` occupy `MODULE_SLOT` and use the
  core dispatch route directly, bypassing the adapter’s validator and hook routing.
- **ERC-1271 signature** — `validator[20] || innerSignature`. The adapter
  resolves the validator in the live namespace and relays the authenticated
  caller to `isValidSignatureWithSender`. The in-repository OwnableValidator
  reference signs the supplied message digest directly. Upstream validators
  may apply EIP-191 or ERC-7739 wrapping in `isValidSignatureWithSender`, so
  follow the deployed module's signing rules. A namespace-aware validator
  must enforce its live context in this path as well.
- **Execution** — Single-call data is packed `target[20] || value[32] || calldata`.
  Batch data is `abi.encode(Execution[])`. Use leading mode byte `0x00` for
  single or `0x01` for batch, followed by `0x00` for default execution or
  `0x01` for try execution, then 30 zero bytes. For the wrapped UserOperation
  path, prepend the four-byte `executeUserOp` selector to the full ABI-encoded
  `execute(mode, data)` call. Successful validation issues a transient ticket
  consumed by execution in the same transaction. EntryPoint is responsible
  for nonce sequencing across transactions.
- **Hook context** — For `execute` and `executeFromExecutor`, `preCheck` sees
  the immediate account caller, the value attached to the account call, and
  ABI-encoded execution calldata. For wrapped UserOperations, the caller is
  EntryPoint and the payload is normalized to `execute(mode, data)`.
  `postCheck` receives the bytes returned by `preCheck`. A revert in either
  callback rolls back the execution, including successful calls in a batch.
  Ordinary uninstall calls `onUninstall` and rolls back if it reverts.
  Authorized `forceUninstallModule` removes the adapter's record and skips
  the callback, so external module state can remain.

## Reusing a module address

Installation history is tracked per account, module type, and module address
and survives namespace changes. Before `MIGRA`, a generic module can be
installed once for that account and type. Uninstallation does not reset that
history, even in the same namespace. Advancing the adapter epoch or
migrating to a new namespace makes old installation records inactive. The
adapter rejects a second generic installation at the same address even if
the old external module state is still present or has been cleaned up.

After `MIGRA`, every installation requires a module that implements
`IGlauxNamespaceAware`. The adapter rejects a generic module with
`InvalidModule()` in both `bootstrapModules` and `installModule`, whatever
its installation history says. Before `MIGRA`, whoever controls the
classical keys can write or clear that history and can initialize a generic
module for the account, so neither can be trusted afterwards. All ERC-7579
modules in this repository implement the interface. An account that relies on
a generic third-party module needs a namespace-aware version of it before it
migrates.

`IGlauxNamespaceAware.supportsGlauxNamespace()` is a capability declaration.
The adapter supplies the pending tuple through the pinned implementation's
`installContext(account, module)` during installation. A reusable module
must scope owners, policies, allowances, and other authorization state to
`(account, namespace, generation)` and select the live tuple when authorizing
a call. Signatures that must expire on reinstall should also bind that tuple
into the signed digest. A wrapper that merely returns `true` while continuing
to read account-only state is unsafe. The capability probe cannot verify
isolation, so accepting such a wrapper can reactivate stale authorizations.

## Offline harness and upstream deployments

[ThirdPartyInterop.t.sol](../test/erc7579/ThirdPartyInterop.t.sol) exercises
self-contained references for the three patterns against a real
`GlauxAccount` clone and adapter. The tests use the in-repository Solidity
interfaces and a local driver at the EntryPoint address. They require no
external runtime dependencies and do not certify upstream deployment
bytecode or the full upstream module feature sets. The reference patterns
come from Rhinestone's [OwnableValidator](https://github.com/rhinestonewtf/core-modules/blob/main/src/OwnableValidator/OwnableValidator.sol),
[OwnableExecutor](https://github.com/rhinestonewtf/core-modules/blob/main/src/OwnableExecutor/OwnableExecutor.sol),
and [ColdStorageHook](https://github.com/rhinestonewtf/core-modules/blob/main/src/ColdStorageHook/ColdStorageHook.sol).

Set the test root to the harness directory in a release checkout, where the
unrelated ERC-4337 integration suites' dependency is absent.

```sh
FOUNDRY_TEST=test/erc7579 \
  forge test --offline --match-path test/erc7579/ThirdPartyInterop.t.sol -vv
FOUNDRY_TEST=test/erc7579 FOUNDRY_CONFIG=foundry.osaka.toml \
  forge test --offline --match-path test/erc7579/ThirdPartyInterop.t.sol -vv
```

For a deployment-specific run, pin the upstream source commit, chain ID,
block, deployed address, and expected runtime code hash. In a separate
fixture, substitute the deployment address in the signed installation call,
check its code hash before installation, and supply the deployment's own
initialization data and execution ABI. Use a fork at the pinned block or
prepare a local snapshot with the required runtime code and state ahead of
time. Include any proxy implementation and dependency state in the pin and
exercise the deployment's actual policy assumptions.
