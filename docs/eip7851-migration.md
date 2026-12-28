# Same-address EOA migration (draft EIP-7851 and EIP-8151)

These contracts are experimental R&D, off by default and outside the proposed frozen `v0.6.0` core audit scope.

This page describes the opt-in contracts that move an existing externally owned account (EOA) to a post-quantum-only glaux account at the same address. They depend on two draft protocol changes, [EIP-7851](https://eips.ethereum.org/EIPS/eip-7851) and [EIP-8151](https://eips.ethereum.org/EIPS/eip-8151), which have yet to activate on Ethereum mainnet. Every measurement below comes from a local EVM simulation of those drafts.

The six frozen core contracts are unchanged. The migrated account runs the same `GlauxAccount` code, storage layout and built-in `pqSpend` as a native `n = 0` account.

## Why an EOA cannot retire its key today

An EOA address is derived from a `secp256k1` public key, and the protocol treats that key as the account's root authority. Two things keep it alive on Ethereum today:

- **EIP-7702 delegation is reversible.** A delegated EOA runs contract code, but its key still signs transactions, and any new authorization tuple it signs replaces the delegation. Whatever policy the delegated code enforces, the key can remove it in one transaction.
- **`ecrecover` keeps answering for the key.** Contracts that accept ECDSA signatures (`permit`, signed orders, multisig owner checks) keep honoring signatures from the EOA regardless of the code it runs.

Once an EOA has sent a transaction, its public key is on chain. An adversary who can derive the private key from it controls the address on every chain. Until now the only remedy has been to move assets to a new address, which leaves approvals, positions, names and allowlist entries behind ([FAQ](faq.md#can-i-convert-an-existing-seed-phrase-wallet-eoa-into-glaux-at-the-same-address)).

## What the drafts add

- **EIP-7851** adds `SETSELFDELEGATE` (opcode `0xA7`). Executed by an account whose code is a delegation indicator, it sets the indicator to `0xef0101 || target` when the transaction ends. An account carrying `0xef0101` can no longer originate transactions or accept EIP-7702 authorizations.
- **EIP-8151** restricts the `ecRecover` precompile. When the recovered address carries `0xef0101`, the precompile returns empty output, the same shape as an invalid signature. [Draft EIP-8565](https://eips.ethereum.org/EIPS/eip-8565) proposes a separate exception via `VOUCH` (`0xa5`). Its dedicated storage is inaccessible through `TSTORE` and `TLOAD`.

Together they let an EOA hand control to contract code permanently, at its existing address. The measurements and transient vouch slot below describe the local simulation in [`Eip7851VmHarness.sol`](../test/modules/eip7851/Eip7851VmHarness.sol). The [pre-launch Day-0 runbook](hegota-devnet1-runbook.md) uses an empty module triple. Support for `0xa5` is deferred to Day-1 after the specification freeze targeted for ACDE #252.

## Architecture

The new code lives in `src/modules/` and adds five opt-in entries to [`codehash.lock`](../codehash.lock) with `canonical: false`: four contracts and the `Glaux7851ShellCode` library. The anchor is an ordinary glaux clone with no new code.

| Contract | Role |
|---|---|
| `Glaux7851Shell` | EIP-7702 bootstrap target, `127 B` of runtime. The last instruction is `0xA7`. Library `Glaux7851ShellCode` builds the bytecode. |
| `Glaux7851Migration` | Migration logic. The shell reaches it by `DELEGATECALL`, so it runs in the EOA's storage. |
| Anchor clone | An ordinary 52-byte glaux clone of the pinned `GlauxAccount`. It becomes the permanent delegate. |
| `Glaux8151VouchModule` | Optional module for call-scoped and relayable post-quantum vouches. |
| `Glaux7851AccountFactsLens` | Reader that extends the frozen `GlauxPqAccountFactsLens` to `0xef0101 \|\| ANCHOR` accounts. |

[`test/size/GlauxSize.t.sol`](../test/size/GlauxSize.t.sol) deploys the set under the strict Osaka limits and asserts the `127 B` shell and the `52 B` anchor runtime.

### Deployment

Per chain, deploy once and share across holders:

1. The anchor clone, the vouch module and the migration logic. `Glaux7851Migration(account, checks, anchor, vouch, shell)` takes the predicted `CREATE` address of the shell. Its constructor reverts if `account` has no code, if `shell` is zero, or if any pin fails: `account` and `checks` must keep their code hashes, `anchor` must carry the clone runtime of `account`, and the migration pins the supplied vouch runtime. Deploy `Glaux8151VouchModule(verifier, verifierHash)` with the SLH backend of the pinned checks contract. The migration verifies both backend pins. The deployer must independently check the vouch runtime before supplying its address.
2. `Glaux7851Shell(logic, anchor)`, which embeds both addresses in its runtime.

### The migration transaction

The holder signs an EIP-7702 authorization for the shell and sends one transaction from the EOA to itself calling `migrate(bytes payload)`. The authorization can ride in the same type-4 transaction.

```text
payload = 0x01 ‖ birthLen(2) ‖ PQ BirthSegment(birthLen) ‖ pqSpend canary
```

1. **Shell.** Empty calldata stops. A caller other than the account itself reverts. Otherwise the shell copies the calldata, `DELEGATECALL`s the migration logic and requires exactly 32 bytes of return data equal to `keccak256("glaux.eip7851.migrate.ok.v1")`. A logic revert is bubbled. Any other reply reverts empty.
2. **Guards.** `migrate` refuses a direct call on the logic contract and any caller except the account. The account code must be exactly `0xef0100 || EXPECTED_SHELL`, the shell runtime must match its expected hash, and all four constructor pins are checked again.
3. **Foreign birth.** The birth segment is an `n = 0` post-quantum birth. It must carry `pqEpoch = 1`, a zero salt, two to four distinct key IDs, and one `SLH-DSA-SHA2-128s` possession proof per key, checked by the frozen `GlauxChecks.checkBirthProofs`. The module triple is empty or exactly the pinned vouch module with a zero `initPolicyHash`. "Foreign" means the segment is not tied to a `CREATE2` address: the proofs bind the account address through the EIP-191 digest, and the address is the EOA's.
4. **Authoritative overwrite.** The logic writes all eight protected glaux slots, whatever they held before: `STATE_SLOT = ANCHORED | MODE_PQ`, `PQ_ROOT_SLOT`, the module triple in `MODULE_SLOT`, `MODULE_HASH_SLOT` and `INIT_POLICY_SLOT` (module epoch `1` when a module is set), and zero in `PQ_SCHEME_SLOT`, `PQ_SCHEME_HASH_SLOT` and `PUBLISHED_SLOT`. An EOA that used other EIP-7702 delegates can carry leftover storage in any of them. It emits `Configured` and `Migrated` as a native `n = 0` birth does.
5. **Readback.** The logic `DELEGATECALL`s the anchor for `state()`, `isPqMode()`, `pqRoot()` and `module()` and compares each reply byte for byte.
6. **Live canary.** The canary is a complete `SEL_PQ_SPEND` operation with zero call items. It runs through the anchor and the frozen core, so two reserve keys must produce valid `SLH-DSA` signatures bound to the current root, `chainId`, nonce `0` and an expiry. Afterwards the state word must read `ANCHORED | MODE_PQ | 1`.
7. **Switch.** The logic returns the magic word. The shell pushes the anchor address and executes `0xA7`. When the transaction ends, the account code becomes `0xef0101 || ANCHOR`.

If migration execution fails, its glaux state changes revert. The EOA keeps its key and any EIP-7702 authorization already applied to the account survives. `0xA7` runs only after two reserve keys have proved, on that chain and in that transaction, that they can spend.

With the two-key test vectors in [`vectors.py`](../test/modules/eip7851/vectors.py), the birth segment is 16,027 bytes, the canary 15,920 bytes and the payload 31,950 bytes.

### The permanent delegate

The account delegates to the anchor clone, not to `GlauxAccount`. The clone's 52-byte runtime returns before any `DELEGATECALL` on empty calldata, so 2,300-gas ETH transfers succeed, and every other call reaches `GlauxAccount` the same way it does on a native clone. A delegation straight to `GlauxAccount` would behave differently on zero-value calls ([threat model](threat-model.md#guarantees-and-trust-boundaries)).

After migration the account behaves as a native `n = 0` account in `MODE_PQ`. In the tests, classical `SEL_INIT` and `SEL_SPEND` revert with `BadState()`, plain ETH transfers in succeed, and a third party relays a two-key `pqSpend` that moves funds and advances the nonce. The account cannot originate transactions, so a relayer or bundler submits every operation, and the signed batch can reimburse it ([built-in post-quantum spend](post-quantum.md#built-in-post-quantum-spend)).

### Activating modules after migration

EIP-7851 migration overwrites the eight protected glaux slots. Other EOA storage persists. When installing `GlauxPqDailyModule`, `GlauxPqPolicyModule` or `Glaux7579Adapter` on the migrated EOA with `pqSetModule`, set `initPolicyHash` to `keccak256(abi.encode("glaux.module.activation.v1", chainId, account, opening))`. Use a fresh 256-bit random secret per account and chain, and keep it private until migration is final on that chain.

- For the daily and policy modules, call `activate(opening)` on the account. The modules check the opening against `initPolicyHash` and bind their storage to the opening and module epoch.
- For the ERC-7579 adapter, derive the opening from the `glaux.7579.bootstrap.v2` domain, a fresh secret salt and the hash of the initial module list. Call `bootstrapModules(salt, inits)` on the account to reveal the opening and initialize the adapter's `erc7579.glaux.v2` namespace.

These modules require a valid opening before using their post-migration storage. The opening-bound namespaces isolate state left by earlier delegates. Native `n = 0` CREATE2 clones use their existing initialization paths without this activation step.

### `Glaux8151VouchModule`

> **Compatibility note.** On 2026-12-21, [draft EIP-8151 dropped the transient-storage vouch slot](https://github.com/ethereum/EIPs/pull/12983) in favor of `VOUCH` (`0xa5`) in [draft EIP-8565](https://eips.ethereum.org/EIPS/eip-8565). `Glaux8151VouchModule` targets the pre-2026-12-21 local `TSTORE` simulation. Alignment with `VOUCH` awaits convergence on the relayed-vouch interface discussed in [ethereum/EIPs#13003](https://github.com/ethereum/EIPs/pull/13003#issuecomment-7994984140) and [ethereum/EIPs#12993](https://github.com/ethereum/EIPs/pull/12993).

Under EIP-8151, contracts relying on `ecRecover` stop accepting ECDSA signatures from the migrated address. Some holders still need a legacy contract to accept one specific signature, for example as an owner of an existing multisig. The local harness simulates that exception inside a post-quantum authorized call. The module described here cannot grant an EIP-8565 vouch.

```solidity
function vouchAndCall(
    bytes32 hash, uint8 v, bytes32 r, bytes32 s,
    address target, uint256 value, bytes calldata data
) external payable returns (bytes memory ret);
```

- The caller must be the account itself, which means a call item of a built-in `pqSpend`. The state word must have `ANCHORED`, `MODE_PQ` and `LOCK` set and `UPGRADED` clear, so the module only acts while the core holds the spend lock.
- `target` cannot be the account or zero, and `v` must be `27` or `28`.
- The module computes `slot = keccak256(keccak256("EIP-8151 vouch") ‖ hash ‖ uint256(v) ‖ r ‖ s)`, the exact 128-byte precompile input under a domain prefix. It runs `TSTORE(slot, 1)`, `CALL`s the target, restores the previous slot value and bubbles any revert.
- The target and its subcalls can recover that one input as the account until the target returns. The high-`s` twin and `v + 256` are different inputs and stay refused.
- `isValidSignature` returns `0xffffffff`. The module does not serve ERC-1271.

The module can be committed in the birth segment or installed later with `pqSetModule`. The ECDSA signature still comes from the old key. The call-scoped path restores any pre-existing relay grant for the same tuple.

The [relayable vouches draft](https://github.com/mortezashojaei/relayable-vouches) adds `vouch(Vouch[],uint256,bytes)`. Any caller, including the account itself, must supply the compact PQ opening and ordered signature pair over the exact EIP-712 digest from `vouchAuthorizationHash`. The account must be anchored in PQ mode, unlocked and unupgraded. An empty list still requires authorization. The domain binds the chain and the account. Each entry binds the exact hash, recovery ID, r and s.

A relay grant remains visible through `isVouched` until transaction or EIP-8141 frame end. Any caller can resubmit the authorization through its inclusive deadline while the reserve remains current. Applications must enforce their own replay protection. The module advertises `IRelayableVouches` via ERC-165. The frozen account handles `supportsInterface` itself and reports only its built-in interfaces.

### `Glaux7851AccountFactsLens`

The lens extends the frozen [`GlauxPqAccountFactsLens`](../src/modules/GlauxPqAccountFactsLens.sol), which reports facts for the proposed [`IPostQuantumAccount` interface](https://github.com/ethereum/ERCs/pull/2327).

- `isEcdsaDisabled(address)` returns true when the account code is exactly 23 bytes and starts with `0xef0101`.
- For such an account, `getPqAccountFacts`, `labelOf` and `factsOf` require the delegate to carry the clone runtime of the base lens's implementation and that implementation to keep its code hash. The lens constructor takes the base lens and the trusted vouch runtime hash. It requires anchored, unupgraded state and either an empty module address or a module whose recorded and live hashes match that pin. It probes `state()`, `module()`, `isPqMode()` and `pqRoot()` on the account with 100,000 gas each (`ProbeGasTooLow` below 110,000 gas left). A migrated account reports `PostQuantumOnly`, scheme `SLH-DSA-SHA2-128s`, its root as the key commitment, itself as the upgrade authority and no classical authority.
- Any other account goes to the base lens. EIP-7702 `0xef0100` accounts get a label without facts. An unrecognized `0xef0101` delegate is `NotStated`.

## SDK classification and stealth receive

`classifyDelegationPrefix` distinguishes ordinary code, malformed designators, `0xef0100` and `0xef0101`. `parseDelegationDesignator` extracts the target from an exact 23-byte designator. In account facts, `hasActiveEcdsaRoot` is `true` for EIP-7702 and `false` for draft EIP-7851, whose `requiresEip7851Activation` flag calls for a network check. The legacy EOA sweep refuses a `0xef0101` source because its old key cannot authorize transactions. SDK runtime pins refuse the `0xef01` prefix for modules and delegate targets.

An initialized glaux clone or a glaux EIP-7851 account on an activated network can publish its meta-address with `encodeErc6538RegisterKeysCall`. Use the returned `target` as `to` when building a glaux spend call and set the call's `minCallGas`. `encodeErc5564AnnounceCall` prepares announcements with the caller's ephemeral public data and view tag. Both use ordinary `CALL` and require zero module installations. `parseStealthMetaAddress` accepts raw bytes or `st:eth:0x…` text. It recognizes the 66-byte, two-key scheme 1 form and the 1,250-byte draft scheme 3 form. Pass the registry scheme ID explicitly for other schemes and validate their payloads in the client. ERC-8441 uses ML-KEM for announcement privacy and secp256k1 for spending. [ERC-6538 registry](https://eips.ethereum.org/EIPS/eip-6538), [ERC-5564 announcements](https://eips.ethereum.org/EIPS/eip-5564), [ERC-8441 hybrid scheme](https://eips.ethereum.org/EIPS/eip-8441).

After the client identifies a payment, `planStealthReceiveSweep` builds unsigned ETH and ERC-20 transactions from the one-time address to the independently verified vault. Supply raw code and vault state read at one trusted block, the expected implementation hash, and, for an EIP-7851 vault, its anchor code and network activation status. The source must have empty code. The client handles key derivation and signing, rechecks chain state before signing, and leaves enough ETH at the source for gas. An on-chain sweep publicly links the one-time address to the vault.

## Local simulation results

Foundry does not implement either draft. [`Eip7851VmHarness.sol`](../test/modules/eip7851/Eip7851VmHarness.sol) models them:

- `SETSELFDELEGATE` is a `CALL` into a host contract. The simulation shell matches the production shell's first 126 bytes (`Glaux7851ShellTest.test_bytecode`) and replaces the final `0xA7` with that call.
- The host records a pending target, applies `0xef0101` at a modeled end of transaction, and refuses originations and new authorizations afterwards.
- The host models the restricted `ecRecover` output and the vouch lookup.

A real EIP-7702 pointer supplies dispatch, and only the raw code seen by the simulated protocol changes to `0xef0101`. These are local results. Nothing here ran on a fork with the drafts active.

| Check | Recorded result |
|---|---|
| One-transaction migration, two-key reserve (`MigrationStateTest.test_prefixGas --isolate`, optimized build) | `4,112,212` gas, `24.51%` of Osaka's EIP-7825 cap of `16,777,216` |
| Prague and Osaka bytecode for the five new lock entries | Identical |
| Branch coverage of the three new sources | 100% |
| Targeted mutants in [`run_mutation_campaign.py`](../scripts/tools/run_mutation_campaign.py) | 20/20 targets killed locally (`12` `eip7851-*` and `8` `eip8151-*`; 16/16 in the earlier run plus 4/4 for the `v0.11.0` delta). |

`test_prefixGas` with `--isolate` measures the isolated transaction through the shell with `STOP` in place of `0xA7` (`4,078,112` gas including intrinsic and 31,950-byte calldata), adds a modeled `9,100` gas for `SETSELFDELEGATE` (`4,087,212`) and `25,000` gas for one EIP-7702 authorization before refunds (`4,112,212`), and asserts that the total stays under the cap. The transaction verifies four `SLH-DSA` signatures: two possession proofs in the birth segment and two in the canary.

The Solidity lens suite and the SDK use the same nine [detector vectors](../test/vectors/eip7851/detector-cases.json). The vectors cover one EIP-7702 indicator, two EIP-7851 indicators with distinct delegate targets, an empty-code EOA, ordinary contract code, an unknown indicator version, short and long indicators, and a bare `0xef01` prefix. The fixture records code size, prefix, code hash and the expected classification and delegate.

## Threat model and operational limits

- **One chain at a time.** `0xA7` changes the account on the chain where it runs. On every other chain the same address is still an EOA controlled by its `secp256k1` key, with whatever it holds there. The canary binds `chainId`, so each chain needs its own canary pair. The birth proofs bind only the address and can be reused. Unlike `MIGRA`, which anyone can deliver, this migration is an ECDSA transaction from the EOA itself, so the holder needs native gas on each chain.
- **Migrate before the key falls.** The migration transaction is signed by the key it retires. Once an attacker can derive that key, the attacker can drain the account, re-delegate it, or migrate it to the attacker's own reserve keys first. The window closes when a cryptographically relevant quantum computer appears, and earlier for a key that leaks.
- **Sending before activation.** On a chain without EIP-7851, `0xA7` is an undefined opcode. The transaction halts exceptionally, reverts every write and consumes its whole gas limit. The EIP-7702 authorization stays applied, so the EOA is left as `0xef0100 || shell`. The shell is inert: empty calldata stops (ETH still arrives), other callers revert, and a self-call fails the same way. The key still controls the account and can delegate elsewhere (`MigrationGuardsTest.test_productionPreforkRollback`). Clients must confirm activation and simulate before sending.
- **No ECDSA fallback afterwards.** Losing the reserve keys loses the account on that chain. Two keys are the minimum. Three or four tolerate the loss of one ([how many fingerprints](post-quantum.md#how-many-fingerprints-and-why)).
- **Old signatures stop working.** Unused `permit` signatures and signed orders from the EOA stop verifying under EIP-8151 (`Glaux8151VouchTest.test_permitBeforeAndAfter`). On-chain token allowances are storage in the token contract. They survive, and the holder revokes them separately if needed.
- **Code running in the account frame can reach `0xA7`.** In the modeled draft, an account already carrying `0xef0101` can still execute `SETSELFDELEGATE` and re-point its delegate (`Eip7851VmTest.test_replacementAndRollback`). A module runs by `DELEGATECALL` in the account frame, so a module containing `0xA7` could move the delegate away from the anchor. The eight-slot return guard covers storage, not the delegation indicator. `test_bytecode` walks the runtimes of `Glaux7851Migration`, `Glaux7851AccountFactsLens` and `Glaux8151VouchModule` and asserts they contain no `0xA7` instruction. Any module installed on a migrated EOA needs the same check.
- **`0xef0101` and admissibility checks.** `GlauxState.admissible` refuses code that starts with `0xef0100` but not `0xef0101`. A migrated EOA has 23 bytes of code whose hash is the hash of its indicator, so a call site that pins `target.codehash` would admit it as a module, verifier or aggregator. The frozen core keeps its check. Clients should refuse any `0xef01` prefix when they authorize a module or pin a dependency ([module forwarding](post-quantum.md#optional-post-quantum-module)).
- **Discovery.** The migrated account emits no `Discover` log, and recovery tools that require the canonical clone runtime at the address do not list it. The holder keeps the address and the birth segment. The facts lens identifies the account from chain state.

## Notes for EIP-7851 and EIP-8151 implementers

These points came up while building and testing the reference contracts.

1. **Pending versus applied.** The model applies the new indicator when the transaction ends, journaled like storage: a reverted frame discards it and the last write wins. Code reads inside the transaction still return `0xef0100 || shell`. The migration therefore checks the anchor path with `DELEGATECALL` instead of reading its own code. The draft should say what `EXTCODE*` and dispatch return between the opcode and the end of the transaction.
2. **Halting cases.** The model halts in a static context, when the caller's code is not a 23-byte indicator, and when the target is zero. Each case leaves nothing pending (`Eip7851VmTest.test_exceptionalHalts`).
3. **Re-pointing from `0xef0101`.** If the draft lets an account that already carries `0xef0101` execute the opcode again, any code in its frame can change the delegate, including modules. Stating this in the security considerations, or forbidding it, would remove a class of module review.
4. **Undefined opcode before activation.** A bootstrap that ends in `0xA7` fails closed on clients without the draft. That makes it safe to publish and test before activation, at the cost of the burned gas described above.
5. **Restricted output shape.** Returning empty output matches a failed recovery. Legacy callers see `address(0)` or a decode failure, the same as an invalid signature, so no new error path appears.
6. **Vouch slot encoding.** The harness hashes the exact 128-byte precompile input with a domain prefix. With `v` packed into one byte, `v` and `v + 256` share a slot (mutant `eip8151-word`). EIP-8565 hashes all four words without the harness prefix.
7. **Vouch lifetime.** Without restoring the previous slot value in `vouchAndCall`, later call items in the same simulated transaction would still see the vouch (mutant `eip8151-clear`). Draft EIP-8565 vouch storage persists across frames until cleared or the transaction ends.
8. **Indicator checks in existing code.** Wallets, lenses and admissibility checks that match `0xef0100` exactly miss `0xef0101`. Matching the two-byte `0xef01` prefix with a 23-byte length covers both.
9. **Delegate choice.** Delegating to a minimal proxy that answers empty calldata before any `DELEGATECALL` keeps 2,300-gas transfers working and makes the migrated EOA dispatch like any other clone of the same implementation.

## Related documentation

- [Post-quantum design](post-quantum.md)
- [hegota-devnet-1 Day-0 runbook](hegota-devnet1-runbook.md)
- [Threat model](threat-model.md)
- [Multi-chain operation](multichain.md)
- [Evidence](evidence.md)
- [Comparison](comparison.md#post-quantum-comparison)
