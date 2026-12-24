# DeFi session keys (`GlauxDefiSessionValidator`)

[`GlauxDefiSessionValidator`](../src/modules/GlauxDefiSessionValidator.sol) is an opt-in ERC-7579 validator (type `1`) and execution hook (type `4`) for [`Glaux7579Adapter`](../src/modules/Glaux7579Adapter.sol). It ships off by default, sits outside the frozen `v0.6.0` core, and is unaudited — for testnets and local test benches only; do not use with real funds. Release and audit status live in [README status](../README.md#status) and [SECURITY.md](../SECURITY.md).

## Overview and lifecycle

The module lets an account delegate bounded ERC-4337 calls to a `secp256k1` session key without exposing the root quorum on every interaction. Each session fixes a `(target, selector)` allowlist, per-call and lifetime native ETH caps, a lifetime call counter, a validity window, and an optional paymaster sponsor.

Both module types must be installed in the same live `Glaux7579Adapter` namespace before any session can validate or execute:

- **Validator (type `1`).** Install with init data `0x01` (exactly 1 byte).
- **Hook (type `4`).** Install with init data `0x04 || abi.encode(guardian)` (exactly 33 bytes), where `guardian` is nonzero and distinct from the account.

Each installation increments the installation's `sessionRevision` and records its adapter generation (`validatorGeneration` or `hookGeneration`) and pinned core route `(adapter, epoch, codeHashPin, st & MODE_PQ)`.

### Session configuration

`createSession(SessionConfig)` accepts the fields below and rejects any violation with `InvalidConfig()` or `ForbiddenTarget(target)`.

| Field | Type | Rules enforced on chain |
| --- | --- | --- |
| `id` | `bytes32` | Nonzero and unused within the current `(namespace, validatorGeneration, hookGeneration, sessionRevision)`. |
| `signer` | `address` | Nonzero `secp256k1` address, distinct from `guardian`. |
| `validAfter` | `uint48` | Start of the validity window (`validAfter <= validUntil`). |
| `validUntil` | `uint48` | Inclusive expiry (`validUntil > block.timestamp`). |
| `maxCallValue` | `uint128` | Maximum ETH value in wei for a single call leg (`maxCallValue <= maxTotalWei`). |
| `maxTotalWei` | `uint128` | Lifetime cap covering ETH sent across calls plus worst-case self-funded UserOperation fees. |
| `maxCalls` | `uint32` | Nonzero lifetime cap on total executed call legs, counting zero-value calls and each leg of a batch. |
| `sponsor` | `address` | Optional pure paymaster sponsor. Zero permits only self-funded operations; nonzero admits `paymasterAndData` starting with `sponsor` and at least 52 bytes long. |
| `permissions` | `Permission[]` | Between 1 and 32 unique `(address target, bytes4 selector)` pairs. Fixed at creation; no function appends permissions to an existing session. |

### Administration and emergency freeze

`createSession`, `revokeSession(id)`, and `unfreeze()` must be called by the account itself while holding the core root lock (`ANCHORED` set, `UPGRADED` clear, `LOCK` set) — that is, inside a root quorum spend (two classical keys before `MIGRA`, or two SLH-DSA keys through `pqSpend` after `MIGRA`).

`revokeSession(id)` clears `signer` to zero. Because `validUntil` remains nonzero, that `id` cannot be reused within the same installation generation and revision.

`emergencyFreeze(account)` is a regular transaction sent directly by `guardian` with no root quorum required. It sets `frozen = true` and increments `sessionRevision`, immediately invalidating every active session and any in-flight validated execution ticket. Calling `unfreeze()` under the root lock clears `frozen` so new sessions can be created. Reinstalling the hook also clears `frozen` in `onInstall` and advances the revision. Sessions authorized before the freeze remain permanently revoked in either case.

`isValidSignatureWithSender` always returns `0xffffffff`; the module does not serve ERC-1271 signatures.

## Security invariants

The controls below are implemented in [`GlauxDefiSessionValidator.sol`](../src/modules/GlauxDefiSessionValidator.sol) and [`Glaux7579Adapter.sol`](../src/modules/Glaux7579Adapter.sol); [`GlauxDefiSessionValidator.t.sol`](../test/modules/GlauxDefiSessionValidator.t.sol) exercises them.

### Execution modes and target confinement

- **Atomic `CALL` only.** Validation and `preCheck` decode execution payloads through `GlauxExecution.unpack` and `GlauxExecution.decode` (the same decoder used by `Glaux7579Adapter`). Only single `CALL` (`mode == 0x00...00`) and batch `CALL` (`mode == 0x0100...00`) with at most 8 legs (`MAX_BATCH = 8`) are accepted. `DELEGATECALL`, try-mode (`mode[1] == 0x01`), malformed encodings, calls shorter than 4 bytes, and batches above 8 legs are rejected. Any reverting leg rolls back the whole batch and its execution-phase `spentWei` and `callsUsed` debits.
- **Forbidden targets.** `_supportedTarget` runs at `createSession`, `validateUserOp`, and `preCheck`. It rejects the account itself, the validator (`address(this)`), EntryPoint v0.7 (`0x0000000071727De22E5E9d8BAf0edAc6f37da032`), any codeless address, and any address carrying the EIP-7702 delegation prefix `0xef0100` (via `extcodecopy`, catching targets delegated after session creation). `createSession` also rejects the pinned adapter.
- **Installed module blocking.** During `preCheck`, `_systemTarget` additionally rejects the adapter and any contract currently installed on the account as a validator (type `1`), executor (type `2`), hook (type `4`), or fallback handler for that selector (type `3`). `GlauxExecution.decode` also refuses self-calls and the lifecycle selectors `onInstall(bytes)`, `onUninstall(bytes)`, and `setInstallContext(address,bytes32,uint64)`.

### Namespace, generation, and revision binding

Every session key binds the full installation identity:

```text
sessionKey = keccak256(abi.encode(ns, validatorGeneration, hookGeneration, sessionRevision, id))
```

Here `ns` is the live namespace reported by `Glaux7579Adapter.validatorContext(validator)`. Any `MIGRA` migration (which switches to the post-migration revealed policy opening), adapter epoch change, policy change, validator or hook reinstall, or `emergencyFreeze` changes at least one component of `sessionKey` and invalidates all earlier sessions and signed operations.

The validator implements `IFalconSessionChargeable` (advertised through ERC-165) so validation and execution stay bound across an EntryPoint bundle:

1. `validateUserOp` requires nonce key zero (`op.nonce >> 64 == 0`) and checks the live namespace, both nonzero module generations, unfrozen state, active session, fee ceiling, call policy, and signature.
2. `Glaux7579Adapter` queries `executionGasCost(id, op)` and stores `uint256(sessionKey)` in its single-use transient execution ticket.
3. At execution, the adapter calls `chargeExecution(id, value, validatedKey)`, which checks that the installation is still live and unfrozen, recomputes `sessionKey`, reverts `StateChanged()` on any mismatch, verifies the session is active, and stores `sessionKey` in transient storage (`tstore(account, key)`).
4. `preCheck` immediately reads and clears that transient slot (`tload` followed by `tstore(account, 0)`), re-verifies live installation, unfrozen state, time bounds, `_systemTarget`, and `_quoteCalls` (blocking multi-operation bundle overspend or mid-bundle delegation), debits `spentWei` and `callsUsed`, and returns `abi.encode(ns, hookGeneration, sessionRevision)` to `postCheck`.
5. `postCheck` verifies that the installation is still unfrozen and that `ns`, `hookGeneration`, and `sessionRevision` did not change during the external call.

Direct account calls to the adapter (`sender == account`) pass `preCheck` and `postCheck` only while the core root lock (`LOCK`) is held. Any caller other than EntryPoint (with zero `value`) or the locked account reverts `Unauthorized()`.

### ERC-7562 validation purity

- **No forbidden validation opcodes.** `validateUserOp` never reads `block.timestamp` or `block.number` and never executes `TSTORE` (`TSTORE` runs only in `chargeExecution` and `preCheck` during execution). Time bounds are returned packed as `(uint256(validAfter) << 208) | (uint256(validUntil) << 160)` for EntryPoint to enforce.
- **Associated storage layout.** `installations`, `sessions`, and `permissions` all place `address account` as the final mapping key so storage slots remain associated with the account under ERC-7562.
- **Upfront self-funded fee debit.** When `paymasterAndData` is empty, `validateUserOp` checks the worst-case fee `((verificationGasLimit + callGasLimit + preVerificationGas) * maxFeePerGas)` against `maxTotalWei - spentWei` without overflow (`remaining / price`) and debits it from `spentWei` during validation, because EntryPoint can bill reverting executions.

### Digest and 156-byte signature envelope

The session signer signs a 32-byte EIP-191 version `0x00` digest wrapped with `GlauxDigest.wrapFor`:

```text
OP_TYPEHASH = keccak256("DefiSessionOp(address module,uint256 chainId,bytes32 sessionKey,bytes32 userOpHash)")
structHash  = keccak256(abi.encode(OP_TYPEHASH, validator, block.chainid, sessionKey, userOpHash))
digest      = keccak256(0x1900 || account || structHash)
```

This is not EIP-712 (`0x1901`) and not a `personal_sign` (`0x1945`) message: sign `digest` directly with no additional prefix or hash.

Verification calls `GlauxVerify.secp256k1(digest, r, vs, signer)`, which takes ERC-2098 compact `(r, vs)` (`vs = (yParity << 255) | s`) and rejects a digest equal to `0` or `N` (zero modulo the curve order), zero or out-of-range `r`, zero `s`, and high-`s` values (`s > N / 2`).

The complete `userOp.signature` is `156` bytes (`60`-byte adapter envelope + `96`-byte validator payload):

```text
validator[20] || namespace[32] || validatorGeneration[8] || sessionId[32] || r[32] || vs[32]
```

See [ERC-7579 module interoperability](erc7579-interop.md#validation-and-execution-envelopes) for the adapter envelope and EntryPoint nonce rules.

## Limits

- **Selector-only granularity.** A `(target, selector)` permission authorizes every argument combination accepted by that function, including recipients, spenders, swap paths, slippage floors, and token amounts. Allowing an ERC-20 `approve` or a router swap gives the session key full control over every parameter of that call.
- **ETH wei caps do not bound tokens.** `maxCallValue` and `maxTotalWei` constrain native ETH `msg.value` and worst-case self-funded UserOperation fees only. They do not inspect or limit ERC-20, ERC-721, or ERC-1155 amounts.
- **Target contract and proxy trust.** Using a permission requires trusting the target's logic. An upgradeable proxy behind an allowlisted address can change behavior without invalidating permissions. When checking target code during preflight, clients should reject the broader two-byte `0xef01` prefix (which also covers draft [EIP-7851](https://eips.ethereum.org/EIPS/eip-7851) `0xef0101`).
- **Pure paymaster sponsor assumption.** An operation that carries the sponsor's `paymasterAndData` skips the validation-phase fee debit against `maxTotalWei`. Configure only a pure sponsor that never bills the account directly or charges tokens in `postOp`.
- **Non-refundable fee debit on revert.** If a self-funded execution reverts, `callsUsed` and call-value debits roll back, while the worst-case fee charged during `validateUserOp` stays debited from `spentWei`. Unused gas refunded by EntryPoint is not credited back to `spentWei`.
- **Root-quorum administration and fixed allowlists.** `createSession`, `revokeSession`, and `unfreeze` require the account's root quorum under `LOCK`. Permissions cannot be added to or removed from an existing session; changing a policy requires revoking the session and creating a new one with a fresh `id`.
- **Single hook slot.** The DeFi session hook occupies the adapter's only hook slot in the live namespace. While the installation is live and unfrozen, `preCheck` reverts with `InactiveSession()` if an EntryPoint execution reaches it without a DeFi session ticket, so UserOps authorized by other adapter validators fail at execution. The hook reverts with `Unauthorized()` on calls from executor modules and on non-static fallback calls from callers other than EntryPoint or the account itself.
- **Hook scope and forced uninstall.** The hook gates `Glaux7579Adapter` execution only; native compact spends under the core root lock bypass the hook by design. `forceUninstallModule` skips `onUninstall`, leaving storage entries behind while live validation and execution still fail closed because `_liveContext` checks adapter installation state.
- **Classical signer boundary.** Session signers use `secp256k1` even on an account in post-quantum mode; post-`MIGRA` session authority stays bounded strictly by its allowlist, budgets, expiry, and `emergencyFreeze`.

## Client helpers

These pure encoders, storage decoders, offline preflight checks, and digest builders ship alongside the DeFi session module in `@glaux-eth/sdk`.

- **Installation.** `buildDefiSessionModuleInits({ account, validator, codeHash, guardian })`, `encodeDefiInstallValidatorCalldata(validator)`, `encodeDefiInstallHookCalldata(validator, guardian, account)`, and `encodeDefiUninstallModuleCalldata(validator, moduleType)`.
- **Administration.** `encodeDefiCreateSessionCalldata(config, context)`, `encodeDefiRevokeSessionCalldata(id)`, `encodeDefiEmergencyFreezeCalldata(account)`, and `encodeDefiUnfreezeCalldata()`.
- **Offline preflight.** `validateDefiSessionConfig(config, context)` and `validateDefiSessionPermission(permission, { account, validator, adapter })`. The config accepts an optional `sponsor` and the context accepts an optional `now` in seconds.
- **State reading.** `defiInstallationSlot(namespace, account)`, `decodeDefiInstallationWord(word)`, and `encodeDefiInstalledNamespaceCalldata(moduleType, account)`. Both helpers with a `moduleType` argument take `1` for the validator or `4` for the hook.
- **Keys and signatures.** `defiSessionKey(session)`, `defiSessionPermissionKey(sessionKey, target, selector)`, `defiSessionDigest({ chainId, account, validator, session, userOpHash })`, `encodeDefiUserOpDigestCalldata(account, id, userOpHash)`, and `encodeDefiSessionSignature({ validator, session, r, vs })`.

In the validator's storage, `installations` is a nested mapping rooted at slot `0`. `defiInstallationSlot(namespace, account)` returns the first slot of `installations[namespace][account]`. `decodeDefiInstallationWord(word)` reads `validatorGeneration`, `hookGeneration`, `sessionRevision`, and `frozen` from byte offsets `0`, `8`, `16`, and `24`, counted from the least significant byte. The guardian is at slot `+1` relative to the record's first slot, and the validator and hook route pins are at `+2` and `+3`, respectively.

```ts
import {
  decodeDefiInstallationWord,
  defiInstallationSlot,
  defiSessionDigest,
  encodeDefiCreateSessionCalldata,
  encodeDefiEmergencyFreezeCalldata,
  encodeDefiSessionSignature,
  signSecp256k1Raw,
} from "@glaux-eth/sdk";

// 1. Encode createSession calldata (sent by the account under its root quorum lock).
// Offline preflight requires validUntil > validAfter and checks target addresses and selectors.
// Check target code and installed modules against chain state.
const createData = encodeDefiCreateSessionCalldata(
  {
    id: sessionId,
    signer: sessionSignerAddress,
    validAfter: nowSec,
    validUntil: nowSec + 3600n,
    maxCallValue: 1_000_000_000_000_000_000n, // 1 ETH per call
    maxTotalWei: 1_500_000_000_000_000_000n,  // 1.5 ETH lifetime (calls + max self-funded fees)
    maxCalls: 4,
    permissions: [{ target: router, selector: swapSelector }],
  },
  { account, validator, adapter, guardian, now: nowSec },
);

// 2. Read namespace and validatorGeneration from validatorContext(validator) on the account.
// Check hookInstalled with isModuleInstalled(4, validator, "0x") on the account at the same block.
const slot = defiInstallationSlot(namespace, account);
// Read storageWord with eth_getStorageAt(validator, slot, block) at that block.
const install = decodeDefiInstallationWord(storageWord);
if (
  !hookInstalled ||
  install.frozen ||
  validatorGeneration === 0n ||
  install.validatorGeneration !== validatorGeneration ||
  install.hookGeneration === 0n
) {
  throw new Error("validator and hook must both be installed and unfrozen");
}

// 3. Compute the EIP-191 (0x1900) signing digest locally and assemble the 156-byte userOp.signature.
// Use encodeDefiUserOpDigestCalldata only to cross-check the locally computed digest.
const session = {
  namespace,
  validatorGeneration,
  hookGeneration: install.hookGeneration,
  sessionRevision: install.sessionRevision,
  sessionId,
};
const digest = defiSessionDigest({ chainId, account, validator, session, userOpHash });
const { r, s: vs } = signSecp256k1Raw(digest, sessionPrivateKey); // s is the ERC-2098 packed vs word.
const signature = encodeDefiSessionSignature({ validator, session, r, vs });

// 4. Guardian emergency stop (regular transaction sent directly from guardian to validator).
const freezeData = encodeDefiEmergencyFreezeCalldata(account);
```
