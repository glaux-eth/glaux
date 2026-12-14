# Stateless post-quantum daily authorization

> **Status.** glaux is an unaudited reference implementation. Release `v0.8.0` (2026-12-13) is an unbroadcast candidate for the local test bench only, keeping the core contracts, their `codehash.lock` entries, and `deploy/glaux-k1-testnet-candidate.json` frozen at the `v0.6.0` (`d7dfcb46`) unaudited baseline (`canonical: false`, `chains: {}`), with the opt-in `src/modules/` suite expanded and locked with `canonical: false`. Do not use the candidate to hold real funds.

**Opt-in modules in `v0.8.0`.**
[`GlauxPqDailyModule`](../src/modules/GlauxPqDailyModule.sol),
[`GlauxPqPolicyModule`](../src/modules/GlauxPqPolicyModule.sol),
[`StarkBatchAggregator`](../src/modules/StarkBatchAggregator.sol) and
[`Glaux7579Adapter`](../src/modules/Glaux7579Adapter.sol) `1.1.0` live in `src/modules/`.
They are OFF by default, unaudited and locked in `codehash.lock` with `canonical: false`.
The core contracts are unchanged. No transparent STARK verifier is qualified, and no
network is qualified for this protocol.

## 1. What aggregation changes

`GlauxPqDailyModule` limits calls and fees on a spending account. A direct
operation carries a quorum proof. An aggregated operation carries a one-byte
marker and relies on a compatible aggregator for the group proof. Both paths
use the same chain-specific intent and EntryPoint nonce. The reserve retains
its separate two-key SLH-DSA authority. See [PQ recovery](post-quantum.md).

| EntryPoint v0.7 call | `userOp.signature` | Who checks the proof? |
|---|---|---|
| `handleOps` | `0x00` followed by `abi.encode(keyIds, proof)` | The module checks the enrolled root and calls the pinned direct verifier |
| `handleAggregatedOps` | Exactly `0x01` | EntryPoint calls the aggregator for the group and checks the address returned by the module |

The [STARK batch protocol](pq-stark-aggregator-spec.md#daily-module-integration)
uses a different signed digest and requires a Merkle witness in each operation.
Its aggregator cannot directly serve the one-byte daily route in `v0.8.0`.

### Frozen forwarding path

`validateUserOp` in the frozen account accepts validation calls only from its
fixed EntryPoint. On an anchored, unlocked account it forwards a module
operation through an admissible module record. This applies to non-native
execution calldata on the classical path and to the applicable PQ and upgraded
routes. For an unupgraded account in PQ mode, use a dedicated module execution
selector because the native `execute4337WithCallGas` port is closed. The module handles
any required prefund on the forwarded path.

`_forwardIfAdmissible` checks the pinned module code hash, snapshots the core
frame, delegatecalls the module and checks `_moduleFrameFault`. It then
returns the module's returndata byte for byte or propagates its revert. The
EntryPoint interprets the low 160 bits of the returned `validationData` as
zero for direct success, one for signature failure, or an aggregator address
for an aggregate group. The next 48 bits carry `validUntil`, with zero denoting
no expiry at the EntryPoint. The high 48 bits carry `validAfter`. The core needs
no new selector or return-value handling. A separate module leaves the frozen
core source and its [code hash lock](../codehash.lock) entries intact.
[Frozen account](../src/GlauxAccount.sol) ·
[EntryPoint v0.7](https://github.com/eth-infinitism/account-abstraction/blob/7af70c8993a6f42973f520ae0752386a5032abe7/contracts/core/EntryPoint.sol)

The daily and policy contracts each occupy the core module slot on an
anchored, unupgraded account in PQ mode. They are alternatives to each other
and to the ERC-7579 adapter. Neither implements an ERC-7579 validator or hook.

On the [ERC-7579 route](erc7579-interop.md#validation-and-execution-envelopes),
`Glaux7579Adapter` `1.1.0` (`glaux.Glaux7579Adapter.1.1.0`) forwards the inner
signature to an installed validator. A self-call to `setAggregator` pins an
aggregator's runtime code hash in the namespace for the current mode, epoch
and policy from `G.INIT_POLICY_SLOT`. A zero hash revokes authorization.
`isAggregatorAuthorized` checks the live code against the pin. The adapter
preserves the validator's validity window, issues a ticket for direct or
authorized aggregated success and checks the aggregator again on consumption.

## 2. Daily authorization commitment

The daily authorization is EIP-712 typed structured data. `GlauxPqDailyModule`
and [`sdk/src/pqDaily.ts`](../sdk/src/pqDaily.ts) compute the same digest:

```text
DAILY_AUTHORIZATION_TYPE =
  "DailyAuthorization(address account,uint256 chainId,bytes32 policyHash,uint32 moduleEpoch,uint32 schemeId,bytes32 signerSetRoot,uint64 nonce,uint40 validUntil,bytes32 callsHash,bytes32 assetLimitsHash,uint256 maxFeeWei)"
DAILY_AUTHORIZATION_TYPEHASH = keccak256(DAILY_AUTHORIZATION_TYPE)
  = 0x781748e0c92aa4514c11ce981e485281db3a322d495f5dd98734013bd98d05ab

DAILY_DOMAIN_SEPARATOR = keccak256(abi.encode(
    keccak256("EIP712Domain(string name,string version)"),
    keccak256("GlauxDailyAuthorization"),
    keccak256("1")))
  = 0x785d50a4a4dc46ff68446ab3c742f0a9b4009bfe66f4bfb2f5b20bb5546227ca

digest = keccak256(0x19 || 0x01 || DAILY_DOMAIN_SEPARATOR
                   || keccak256(abi.encode(DAILY_AUTHORIZATION_TYPEHASH, a)))
```

The domain carries no `chainId` and no `verifyingContract`. The struct binds
`account` and `chainId` instead, so the commitment does not depend on the
wallet that displays it. Every member is a static type, so
`abi.encode(DAILY_AUTHORIZATION_TYPEHASH, a)` is the twelve-word EIP-712 struct
encoding. The SDK exposes the separator as `DAILY_AUTHORIZATION_DOMAIN_SEPARATOR`
and the digest as `hashDailyAuthorization`. A signature over this digest cannot
be replayed as any other Glaux message.

| Field | Type | Verification rule |
|---|---|---|
| `account` | `address` | The spending account in whose context calls run |
| `chainId` | `uint256` | The chain where this intent may execute (`block.chainid`) |
| `policyHash` | `bytes32` | Hash of the deployment policy and current authority generation |
| `moduleEpoch` | `uint32` | The active module epoch in the frozen account's routing record |
| `schemeId` | `uint32` | Deployment parameter passed to the direct verifier. Only the separate STARK aggregator fixes the scheme to `1` |
| `signerSetRoot` | `bytes32` | The active commitment to the canonical, distinct signer set |
| `nonce` | `uint64` | Must equal the full `op.nonce`, so the 192-bit EntryPoint nonce key is zero. EntryPoint enforces sequencing |
| `validUntil` | `uint40` | The last valid timestamp in seconds. Zero is invalid for a daily authorization |
| `callsHash` | `bytes32` | Hash of the exact ordered calls |
| `assetLimitsHash` | `bytes32` | Hash of the canonical limits approved for this intent |
| `maxFeeWei` | `uint256` | Signed ceiling for the gas calculation in section 4, in wei |

`callsHash` is `keccak256(abi.encode(DailyCall[] calls))` with
`DailyCall(address target, uint256 value, bytes data)` in execution
order. The module accepts one to eight calls. `assetLimitsHash` is
`keccak256(abi.encode(DailyAssetLimit[] limits))` with
`DailyAssetLimit(address token, bytes4 action, address counterparty, uint256 maxAmount)`,
strictly ascending and unique by `(token, action, counterparty)`. Native ether
uses `token = address(0)` and `action = bytes4(0)` with the call target as
counterparty. An ERC-20 limit uses the `transfer` selector (counterparty is the
recipient) or the `approve` selector (counterparty is the spender). Amounts use
the asset's base unit. `signerSetRoot` is `keccak256(abi.encode(bytes32[] keyIds))`
over `THRESHOLD` to four strictly ascending, nonzero key IDs. The SDK computes these commitments with
`hashDailyCalls`, `hashDailyAssetLimits` and `hashDailySignerSet`. The effective
limits are the intersection of the signed limits and the installed policy. The
account derives the commitments from the transport and current configuration
and checks the exact calls against both sets of limits.

The reserve installs the signer set through a `setDailySigners` self-call.
There is no separate guardian role. Installation advances the authority
generation even if the signer set is unchanged, invalidating prior digests
and tickets. The spending counters persist within the module epoch.
The deployment policy commits to the module address, configuration, verifier
and aggregator code hashes and the hash of the ABI-encoded rule table.
`policyHash()` hashes that commitment together with the current generation.
Replacing the module advances the epoch, which selects fresh signer and
budget storage.

The signed commitment is independent of the EntryPoint's `userOpHash`, proof
encoding and transport gas fields. A relayer may choose a direct or aggregate
envelope and reprice it within the signed ceiling. It cannot change the calls,
chain, nonce, authority or expiry. Both paths use the same nonce lane and
replay state. A consumed nonce cannot be reused by changing the witness format.

## 3. Verification and delivery

### Direct path

The module checks that `keccak256(abi.encode(keyIds))` equals the stored
root and that the verifier still matches its code pin. It calls
`IDailyPqVerifier.verifyDailyAuthorization` with the scheme, digest, enrolled
IDs, threshold and proof. The verifier must authenticate the quorum and
return its selector in exactly one ABI word. A successful direct validation
returns a zero authorizer with the signed expiry. The proposed SLH-DSA
profile still needs a qualified verifier. The direct route does not require
an aggregator.

### Aggregate path

The single byte `0x01` selects aggregation. The module checks the live
policy and confirms the pinned aggregator is admissible. It returns the
aggregator address with the signed expiry, or `1` if the pin check fails.
The direct verifier is not called. EntryPoint checks the group through
`IAggregator.validateSignatures` before account validation.

A compatible aggregator must authenticate each daily digest against its
signer set. The [daily module tests](../test/modules/GlauxPqDailyModuleProd.t.sol)
use `DailyProdAggregator`, a mock that hashes ordered tuples of sender,
digest and signer root. It provides no cryptographic verification.

### Execution ticket

On both paths, validation checks the sender, canonical `executeDaily`
calldata, nonce, nonzero expiry, fee ceiling and per-operation limits.
Successful validation issues a one-use transient ticket bound to
`(account, moduleEpoch, authorityGeneration, nonce, callsHash)`.
Only EntryPoint can consume it. EntryPoint enforces the signed expiry.
Execution recomputes the ticket with the live epoch and generation and
debits all period budgets before the first call.

For the three v0.7 hooks, see the pinned
[aggregator interface](https://github.com/eth-infinitism/account-abstraction/blob/7af70c8993a6f42973f520ae0752386a5032abe7/contracts/interfaces/IAggregator.sol).

### Post-quantum soundness requirement

Authorization via an aggregator must depend on on-chain verification of a
transparent hash-based STARK. FRI and WHIR are candidates for the proximity
argument. leanVM, Plonky3 and Stwo are candidate implementations or toolkits.
Their names do not establish security for a configured verifier. Deployment
requires explicit assumptions and parameters for quantum soundness, including
the commitment and transcript hashes, Fiat–Shamir transformation, field and
query parameters, security loss under batching and recursion, and the maximum
number of statements. The proof program and on-chain verifier must agree on
the public inputs and reject unconstrained witnesses and malformed proofs.
[WHIR](https://eprint.iacr.org/2024/1586) · [leanVM](https://github.com/leanEthereum/leanVM) ·
[Plonky3](https://github.com/Plonky3/Plonky3) · [Stwo](https://github.com/starkware-libs/stwo)

Groth16, KZG and other pairing- or curve-based proofs, including instances
over BN254 or BLS12-381, must not be accepted as, or substitute for, the
STARK verification. This also applies to a curve proof that wraps, compresses
or attests to a STARK: the on-chain verifier must verify the hash-based STARK
itself. A quantum attacker who can defeat the outer proof's soundness can
bypass the inner signature checks.

## 4. Spending and fee isolation

The [Falcon session validator](../src/modules/FalconSessionValidator.sol)
stores the 1,024-byte public key in 32 storage words. It limits targets,
selectors, native value and account-borne gas. For ERC-20 calls, target and
selector checks leave the token amount and the spender inside calldata
unconstrained. The daily module stores a single `bytes32` signer-set
commitment and takes the key and membership witness from the submission.
This trades persistent storage for witness data and verification work.

- **Transfers.** Check the token contract, recipient, selector and amount
  for each ERC-20 `transfer`. Debit spending limits on the sum of authorized
  amounts across all calls in the operation and the relevant policy period.
  Use audited token semantics and reject unsupported selectors, arbitrary
  delegation and unrestricted calls.
- **Approvals.** Check the exact token and spender in `approve` and cap
  the resulting allowance per pair. Reserve outstanding allowance exposure
  in the same asset budget as transfers. Expiry of the daily authorization
  does not revoke a token allowance. Account for an old allowance that the
  spender can consume before a replacement lands. Use zero-first changes,
  explicit revocation or a bounded one-use execution design where applicable.
- **Fees.** Both modules reject nonempty `initCode` and `paymasterAndData`.
  For a nonzero `maxFeePerGas`, the sum of verification gas, call gas and
  `preVerificationGas` must fit in `floor(ceiling / maxFeePerGas)`. At a
  zero price the gas-budget division is skipped. The policy module uses
  `MAX_FEE_WEI` directly. The daily module uses the signed `maxFeeWei`,
  which must itself be at most `MAX_FEE_WEI`. The [SDK](sdk.md#daily-authorization)
  separately estimates the fee including caller-supplied L1 data costs and
  defaults to a $3 ceiling. The caller supplies the price quote.

### Implemented policies in `v0.8.0`

**Daily spending.** The daily module sums amounts per limit key and enforces
both the signed and installed maxima. All rules for a token share one
`periodCap` for each fixed interval `block.timestamp / PERIOD`. Outstanding
approval reservations carry into the next interval. Revoking an approval
stops future carry but leaves the amount charged for the current interval.

**Policy vault.** `GlauxPqPolicyModule` uses its own EIP-712
`GlauxPqPolicyOperation` under the `GlauxPqPolicy` domain, version `1`.
The operating key signs the account, chain ID, module epoch, authority
generation, full `uint256` nonce, calldata hash and nonzero `uint48` expiry.
The signature contains the six-byte expiry followed by the proof.
EntryPoint calls `validateUserOp` and `executeUserOp`. Two spending paths
are available.

- Immediate `spend` charges rolling 24-hour, eight-entry rings for both
  `(asset, counterparty)` and the asset aggregate `(asset, address(0))`.
  A capped approval reserves a slot in each ring with `RESERVED_TIMESTAMP`.
  Revocation starts a fresh 24-hour charge in both slots.
- `proposeLargeSpend` records the calls hash under the proposal nonce and
  sets `eta = block.timestamp + DELAY`. `executeLargeSpend` requires the
  same calls and runs without the rolling caps. Validation returns
  `validAfter = eta` and `validUntil = min(signedExpiry, eta + EXPIRY)`.
  Execution also checks the inclusive queue window. Both `DELAY` and
  `EXPIRY` are positive and individually bounded by 30 days.

The operating key can submit `emergencyFreeze` and `cancelLargeSpend` through
EntryPoint. The reserve can also invoke both by self-call. Only the reserve
can call `unfreeze` or `setAuthority`. A freeze blocks immediate spending,
proposals and queued execution. Cancellation and native reserve operations
remain available. Rotating the authority invalidates queued spends and
tickets while preserving the freeze and rolling windows. Changing the
module epoch selects fresh `glaux.pqPolicy.*` storage.

`PqDailyRulesCode` and `PolicyVaultRulesCode` store inert rule tables.
The modules signal rule violations with custom errors. See the
[daily tests](../test/modules/GlauxPqDailyModuleProd.t.sol) and
[policy tests](../test/modules/GlauxPqPolicyModuleProd.t.sol). The latter
use `_isPolicySlot` to check the namespace of recorded writes. The
[policy vault prototype](../test/pq-daily/GlauxPqPolicyVault.t.sol)
has its own implementation.

### Reserve separation

Hold reserves on a separate account controlled by the SLH-DSA quorum. The
quorum funds a capped spending sub-account with limited assets and fee
deposit. It alone authorizes replenishment, limit increases and access to
the reserve. The reserve grants no debit allowance to the spending account
or its signers, routes no module that the daily authority controls, and
shares no signer with it. Each replenishment is a single-use reserve
authorization. Size exposure to include the spending account's balances,
existing approvals, fee deposit and any outstanding replenishment authority.
A complete compromise of the daily authority then loses at most the
sub-account's holdings.

The frozen frame guard checks eight core storage words before delegated
returndata can escape the frame. It checks invariants for the state, module
and scheme records, PQ root, publication and initial policy. A module can
still make external calls and write other storage. The separate spending
account bounds financial exposure even if its module or daily authority
fails. See [account guarantees](threat-model.md).

## 5. Native account abstraction and signer state

[EIP-8141](https://eips.ethereum.org/EIPS/eip-8141) proposes native transaction
frames for verification, payment and execution, including a direct
leanSPHINCS verification claim. [EIP-8288](https://eips.ethereum.org/EIPS/eip-8288)
proposes dependency verification frames that allow eligible claims to be
satisfied by an aggregate. A future adapter can test the corresponding
claims over the selected key and daily digest and enforce the same policy.
It must qualify the native call binding, fee accounting and nonce mechanism.
If two transports coexist, they must reconcile replay state or use separately
authorized nonce domains. The ERC-4337 transport remains independent of
these proposals. A leanSPHINCS profile must pin the final parameters and
respect signature-volume limits through safe key rotation.

XMSS relies on WOTS+ one-time signing keys. Its signing security assumes
that each leaf signs at most one distinct message. Reusing an index exposes
multiple chain values under the same one-time key and violates that
assumption. The verifier may see only one of the signatures. A signer must
durably reserve the next index before releasing a signature, including for
an intent that will later be abandoned, replaced, censored or reorged.
Device rollback, restoring a stale backup and concurrent signing on two
devices can violate the invariant before any on-chain check can help.
[RFC 8391](https://www.rfc-editor.org/rfc/rfc8391) ·
[NIST SP 800-208](https://csrc.nist.gov/pubs/sp/800/208/final)

Independent per-chain XMSS keys partition leaf reuse across chains but leave
each device responsible for maintaining the state and backups for every
signer on every chain. A personal `2-of-N` wallet must be able to use any two
available enrolled signers after device loss. Coordinating monotonic state
and recovering each chain's counters adds failure modes to that quorum.
An XMSS + STARK construction can prove that signatures verify and that
indices are distinct in its included transcript. It cannot prove that a
signer never released another signature at the same index outside the
transcript. Requiring a common allocation service would make direct recovery
depend on that service. This profile rejects both stateful alternatives.
SLH-DSA and leanSPHINCS have no per-signature leaf counter to recover.

## 6. Local proof of concept

The daily and policy tests linked in section 4,
[`test/modules/StarkBatchAggregatorProd.t.sol`](../test/modules/StarkBatchAggregatorProd.t.sol)
and [`test/modules/Glaux7579AdapterAggregator.t.sol`](../test/modules/Glaux7579AdapterAggregator.t.sol)
exercise the `src/modules/` contracts. The EIP-712 PoC suite
[`test/pq-daily/GlauxPqDailyModule.t.sol`](../test/pq-daily/GlauxPqDailyModule.t.sol)
checks the section 2 typehash, domain separator, struct encoding and digest.
The two fixtures below predate the daily and policy modules. The integration fixture
still hashes its authorization as the earlier
`keccak256(abi.encode(keccak256("glaux.pqDaily.authorization.v1"), authorization))`
draft, which section 2 replaces. Its results cover the forwarding and ticket mechanics only.

The [integration fixture](../test/pq-daily/GlauxPqAggregatorPoC.t.sol) uses real
frozen Glaux clones in a fixture-installed post-MIGRA state and the real
EntryPoint v0.7 runtime. It covers the raw aggregator return word, rejection
of a mismatched batch proof, successful execution across five accounts with
unchanged core frames, rollback of a protected-slot write before an
aggregator return, direct execution with the aggregator absent, and a single
persistent signer commitment read. Its negative cases reject amounts above
each cap, a wrong recipient or spender, unsupported selectors, and a fee
above the ceiling through the gas price, either gas limit or
`preVerificationGas`. An aggregated validation returns `1` once the pinned
aggregator's code is changed or removed, with no prefund paid and no ticket
issued. Execution tickets follow the tuple in section 3: a ticket fails for
other calls, another nonce, another account, an advanced module epoch or an
advanced authority generation, and it is consumed once by EntryPoint only.
The module constructor rejects a policy whose two limits name different
tokens or whose actions differ from the ERC-20 `transfer` and `approve`
selectors.

The [sub-account fixture](../test/pq-daily/GlauxPqSubAccount.t.sol) runs the
reserve pattern of section 4 on two frozen clones in PQ mode. A main vault
holds 100 ether and 10,000 test tokens under a `2-of-3` or `2-of-4` SLH-DSA
reserve and funds a daily sub-account with 0.5 ether and 500 tokens through
one reserve spend. A fully compromised daily module then drains the whole
sub-account through EntryPoint. The vault keeps 99.5 ether and 9,500 tokens
with unchanged core slots and nonce. It grants no allowance, rejects
operations authorized by daily signers, refuses the compromised module code,
rejects keys outside its root and refuses a replay of the funding
authorization. A different reserve pair then funds a replacement sub-account.

Both fixtures are mock only and have no cryptographic security. The direct
signature and aggregate proof are publicly computable values, and each
SLH-DSA verdict for the reserve is a declared test double for one exact key
and digest. The one-call policy uses per-operation caps for one test token,
a fixed recipient and a fixed spender. The fixture writes the signer
commitment and authority generation directly, checks expiry locally and
returns an exact aggregator address to exercise the raw forwarding path. It
supplies no measurements for real cryptography and does not qualify
ERC-7562 validation, public bundler support, production budgets or a network.
