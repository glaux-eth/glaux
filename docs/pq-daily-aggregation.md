# Stateless post-quantum daily authorization

> **Status.** glaux is an unaudited reference implementation. Release `v0.7.0` is an unbroadcast candidate for the local test bench only, keeping `src/` contracts, `codehash.lock`, and `deploy/glaux-k1-testnet-candidate.json` frozen at the `v0.6.0` (`d7dfcb46`) unaudited baseline (`canonical: false`, `chains: {}`). Do not use the candidate to hold real funds.

**Research proposal for `v0.8+`.** The daily module, policy and batch verifier
below are proposed contracts. The proof of concept exercises the frozen account
and EntryPoint v0.7 with mock cryptography. No network is qualified for this protocol.

## 1. What aggregation changes

Daily authorization limits the calls a spending account can make and the fees it
can pay. The spending account accepts the same signed intent through two
verification paths. A direct submission carries the original post-quantum
signatures. A batch submission carries a validity proof covering those signatures
and the operations in the batch. The reserve retains its separate
`2-of-3` or `2-of-4` SLH-DSA authority. See [PQ recovery](post-quantum.md).

| Question | Direct verification | Aggregated verification |
|---|---|---|
| What does the signer approve? | A chain-specific daily authorization | The same authorization |
| Who submits? | Any holder or relayer with the authorization and signatures | Any prover and relayer with the required witnesses |
| What does the chain verify? | Key openings, signatures, nonce and policy | One ordered batch proof, plus each account's current nonce and policy |
| Which ERC-4337 method delivers it? | `handleOps` | `handleAggregatedOps` |
| What costs remain? | Signature calldata, verification, execution and inclusion | Proof generation, proof and operation calldata, verification, execution and inclusion |

### Frozen forwarding path

`validateUserOp` in the frozen account accepts validation calls only from its
fixed EntryPoint. On an anchored, unlocked account it forwards a module
operation through an admissible module record. This applies to non-native
execution calldata on the classical path and to the applicable PQ and upgraded
routes. For an unupgraded account in PQ mode, use a dedicated module execution
selector because the native `execute4337` port is closed. The module handles
any required prefund on the forwarded path.

`_forwardIfAdmissible` checks the pinned module code hash, snapshots the core
frame, delegatecalls the module and checks `_moduleFrameFault`. It then
returns the module's returndata byte for byte or propagates its revert. The
EntryPoint interprets the low 160 bits of the returned `validationData` as
zero for direct success, one for signature failure, or an aggregator address
for an aggregate group. The next 48 bits carry `validUntil`, with zero denoting
no expiry at the EntryPoint. The high 48 bits carry `validAfter`. The core needs
no new selector or return-value handling. A separate module leaves the frozen
source and [code hash lock](../codehash.lock) intact.
[Frozen account](../src/GlauxAccount.sol) ·
[EntryPoint v0.7](https://github.com/eth-infinitism/account-abstraction/blob/7af70c8993a6f42973f520ae0752386a5032abe7/contracts/core/EntryPoint.sol)

The current [ERC-7579 adapter](../src/modules/Glaux7579Adapter.sol) rejects
`if (uint160(result) > 1) revert Unauthorized();` at line 390, after forwarding
validation to a validator. It issues its execution ticket only for a zero
authorizer. A separately deployed `GlauxPqDailyModule` can use the frozen
account's module route directly. A separately deployed `Glaux7579Adapter` v2
can provide the same feature for opted-in validators by accepting only their
configured aggregator, preserving the validity bits, and issuing an execution
ticket for that branch as well as for direct success. Accepting more return
values alone would leave aggregated execution without a ticket. In both
designs the account's existing authorization path must admit the companion.
The installed policy must pin the aggregator and verifier identities, and an
aggregated operation must fail if those identities lose admissibility.

## 2. Daily authorization commitment

The version 1 digest is `keccak256(abi.encode(DOMAIN, authorization))`.
`DOMAIN = keccak256("glaux.pqDaily.authorization.v1")`. The authorization is
the following static ABI tuple in field order. Integers and addresses use
standard Solidity ABI encoding. A profile must use one canonical encoding for
calls, asset limits, keys and policy, and reject alternate encodings.

| Field | Type | Verification rule |
|---|---|---|
| `account` | `address` | The spending account in whose context calls run |
| `chainId` | `uint256` | The chain where this intent may execute |
| `policyHash` | `bytes32` | Hash of the active canonical policy, including the nonce lane, threshold, module and verifier identities, policy generation and fee model |
| `moduleEpoch` | `uint32` | The active module epoch in the frozen account's routing record |
| `schemeId` | `bytes32` | The registered signature profile, including parameter set, key encoding and signing context |
| `signerSetRoot` | `bytes32` | The active commitment to the canonical, distinct signer set |
| `nonce` | `uint256` | A single-use intent nonce. For v0.7 this is the full EntryPoint nonce, including its 192-bit key |
| `validUntil` | `uint48` | The last valid timestamp in seconds. Zero is invalid for a daily authorization |
| `callsHash` | `bytes32` | Hash of the exact ordered calls |
| `assetLimits` | `bytes32` | Hash of the canonical limits approved for this intent |
| `maxFeeWei` | `uint256` | Maximum total fee exposure of the account for this intent, in wei |

`callsHash` is `keccak256(abi.encode(calls))`, where `calls` is an array of
`(address target, uint256 value, bytes data)` tuples in execution order.
`assetLimits` is `keccak256(abi.encode(limits))`, where `limits` is an array of
`(address token, bytes4 action, address counterparty, uint256 maxAmount)`
tuples sorted lexicographically by token, action and counterparty, with unique
keys. A profile for native transfers can reserve the zero token and zero action
to identify them. Amounts use the asset's base unit. The effective limits
are the intersection of the signed limits and the installed policy. The
account derives the commitments from the transport and current configuration
and checks the exact calls against both sets of limits.

The policy encoding must bind every condition needed to authorize the same
intent on either path. A deployment must publish that encoding, the registry
of scheme identifiers, the exact verifier input and the key opening rules.
For a single-key profile, the commitment can be `keccak256(canonicalPublicKey)`
with the encoding fixed by `schemeId`. For a multi-key profile, use a
domain-separated tree of indexed leaves over canonical keys and a fixed tree
shape. Verification checks membership and counts each distinct enrolled key
at most once. Enrollment rejects duplicate keys, including duplicates at
different indices. Policy or signer replacement must invalidate outstanding
authorizations by advancing a generation or epoch without wrap.

The signed commitment is independent of the EntryPoint's `userOpHash`, proof
encoding and transport gas fields. A relayer may choose a direct or aggregate
envelope and reprice it within the signed ceiling. It cannot change the calls,
chain, nonce, authority or expiry. Both paths use the same nonce lane and
replay state. A consumed nonce cannot be reused by changing the witness format.

## 3. Verification and delivery

### Direct path

The account verifies the signature quorum against the active signer set and
the recomputed digest. The initial direct profile is Pure
`SLH-DSA-SHA2-128s` over the 32-byte digest with a fixed, published context.
A future `leanSPHINCS` profile must have its own identifier and verification
rules. On success the module returns an authorizer of zero with the signed
expiry. The holder must be able to retain the key openings and signatures
and submit through a plain `handleOps` transaction without a prover, approval
from an aggregator or access to a particular bundler. This path is mandatory
for every admitted profile and must remain usable during a prover outage,
subject to the signed fee ceiling, chain capacity and transaction inclusion.
If an aggregate transaction consumes the nonce first, the authorization has
already been used. See [FIPS 205](https://csrc.nist.gov/pubs/fips/205/final).

### Aggregate path

1. The bundler obtains the same signatures and openings used by the direct path.
   The per-operation signature hook can check the original witness and return
   the compact aggregate envelope for the final operation.
2. The prover attests that every operation in the exact ordered group has a
   valid quorum over its daily digest, with the key openings bound to the
   supplied roots. The public statement binds the chain, EntryPoint,
   aggregator, proof program, group length and ordered sequence of
   `(userOpHash, dailyDigest)` pairs. The verifier derives the statement from
   the submitted operations and the relevant account commitments. All
   encodings and length bounds must agree between the verifier and the prover.
3. EntryPoint v0.7 calls the group's `IAggregator.validateSignatures` before
   account validation and reverts on proof failure. It checks each account's
   returned aggregator against the group's address. The module checks the
   live configuration, calls, nonce binding, validity and fee ceiling without
   verifying the individual signatures again. It returns the pinned
   aggregator with the signed expiry.
4. The module issues a transaction-scoped, one-use execution ticket in either
   successful validation branch. The ticket binds the authority generation,
   nonce and exact execution calldata. Only EntryPoint can consume it. Just
   before the first call, execution checks that the current generation and
   any mutable budget still permit the action. EntryPoint validates the group
   before executing it, so any shared budget must account for prior
   reservations and effects within the same transaction.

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
over BN254 or BLS12-381, are forbidden as the sole PQ authorization proof.
A curve proof wrapping a STARK cannot take the place of independent
verification of the STARK. A quantum attacker who can defeat the outer
proof's soundness can bypass the inner signature checks.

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
- **Fees.** For an unsponsored EntryPoint v0.7 operation, bound the fee by
  `(verificationGasLimit + callGasLimit + preVerificationGas) * maxFeePerGas`.
  Compute without overflow and reject costs above `maxFeeWei` before issuing
  a ticket or supplying prefund. Count applicable paymaster, data and chain
  surcharges if the account bears them. Reject payment routes whose maximum
  debit cannot be bounded. Reserve fees even when later execution can revert.
  The client targets a charge below $3 by converting that budget to a
  conservative wei ceiling using a fresh price quote. It automatically
  defers when the quote is unavailable or the estimated operation cannot fit
  under the lower of the signed and current client ceilings. An expired
  authorization needs a fresh signature. The on-chain ceiling is in wei.

Hold reserves on a separate account controlled by the SLH-DSA quorum. The
quorum funds a capped spending sub-account with limited assets and fee
deposit. It alone authorizes replenishment, limit increases and access to
the reserve. The reserve grants no debit allowance to the spending account
or its signers. Size exposure to include the spending account's balances,
existing approvals, fee deposit and any outstanding replenishment authority.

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

The [integration fixture](../test/pq-daily/GlauxPqAggregatorPoC.t.sol) uses real
frozen Glaux clones in a fixture-installed post-MIGRA state and the real
EntryPoint v0.7 runtime. It covers the raw aggregator return word, rejection
of a mismatched batch proof, successful execution across five accounts with
unchanged core frames, rollback of a protected-slot write before an
aggregator return, direct execution with the aggregator absent, token and
fee bounds, and a single persistent signer commitment read.

The direct signature and aggregate proof in the fixture are publicly
computable mock values. The one-call policy uses per-operation caps for one
test token, a fixed recipient and a fixed spender. The fixture checks expiry
locally and returns an exact aggregator address to exercise the raw forwarding
path. It supplies no measurements for real cryptography and does not qualify
ERC-7562 validation, public bundler support, production budgets or a network.
