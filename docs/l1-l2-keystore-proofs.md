# L1→L2 state proofs for MIGRA and PQ reserve continuity

**Implementation scope ([#58](https://github.com/glaux-eth/glaux/issues/58)).** The baseline is `v0.6.0` (`d7dfcb46`).
The opt-in [L1 anchor](../src/modules/GlauxKeystoreAnchor.sol)
records checkpoints authorized by two reserve keys. The [L2 mirror](../src/modules/GlauxL2KeystoreAdapter.sol)
checks account and storage proofs under a root from `IL1StateRootOracle`.
The OP Stack and Arbitrum oracles authenticate Ethereum execution headers through
native rollup data. Consumers wait for destination L2 finality before relying on
an import. The modules are opt-in. `GlauxCoreReplacementV2` shipped in
`v0.11.0`. The `syncFromL1` entry point and enrollment across reference rollups
remain proposals.

The `v0.8.0` [offline verifier](../scripts/tools/verify_l1_l2_proof.py) checks account identity,
commitments, cursor reconciliation and state inclusion as described in sections 2 to 5.
The caller must supply trusted deployment, account and cursor data and independently establish
finality for the execution block hash. The CLI's `execution.finalized` flag affirms that
the consumer's finality policy was met. With these oracles it means the destination
L2 import reached finality. The CLI reports signature verification as `deferred`.
Cryptographic checks require a caller-supplied `slh_verify` callback to `verify_checkpoint_bundle`.
No network is qualified for this protocol. The frozen core contracts remain unchanged.

## 1. What a checkpoint adds

**[Implemented]** Opt-in checkpoint anchor (`GlauxKeystoreAnchor`), L2 mirror (`GlauxL2KeystoreAdapter`), OP Stack and Arbitrum state-root oracles, and offline verifier (`scripts/tools/verify_l1_l2_proof.py`). **[Proposed / Research]** Native `syncFromL1` replacement-core reconciliation and reference-rollup bootstrap enrollment.

A holder can already sign a change once and let anyone deliver it on each compatible copy.
Classical configuration updates, PQ certificates (including new-key proofs) and `MIGRA`
bind the account, omit `chainId` and have no expiry. Spending has separate chain and
expiry checks. A relayer still needs the signed data, an eligible destination state,
inclusion and gas on each network. Until delivery, a lagging copy can still accept
a compromised quorum. Even a finalized change on Ethereum cannot stop a spend that
wins that race on another network.

| Question | Direct delivery in `v0.6.0` | Opt-in checkpoint mirror and proposed `syncFromL1` |
|---|---|---|
| Where does a submitter find the change? | Signed recovery history, published transactions and events | One canonical Ethereum checkpoint for an enrolled account, plus its openings and history |
| Who authorizes and delivers it? | The required quorum signs once per change. Anyone can submit. | PQ enrollment and anchor-specific signatures cost extra. Anyone can submit proofs. |
| What does each destination verify? | Local preconditions and signatures | Oracle-authenticated L1 state, enrollment, ancestry and local preconditions |
| When can a consumer rely on it? | After local execution reaches the required finality | After successful proof import and destination L2 finality |
| What costs remain? | Delivery, execution and data on each chain | L1 setup and writes, proof or message delivery and execution on each chain |

The proposed gain is L1-backed availability of a common discovery point and one rule
for convergence. A supported rollup might spend less on execution or calldata if
proofs replace repeated SLH verification. That requires benchmarks. Direct delivery
remains independent of this anchor and can be faster in an emergency.

[`planMultichainFanout`](../sdk/src/recovery/fanout.ts) is an offline planner. Given
a validated recovery descriptor with signed history and supplied copy states, it
plans ordered `initialize`, `config` and `pq_cert` actions as needed. Set
`eagerMigra: true` to replay the descriptor migration, or pass signed
`migraCalldata` explicitly. Supply a matching signed tag-0 `upgradeCalldata`
to plan an upgraded copy, which otherwise reports `diverged`. Pass `now` in
Unix seconds to check the upgrade expiry. When both calls share a reserve,
`migra` precedes `upgrade`. An external submitter obtains state, arranges any
required deployment, rechecks expiry, pays or sponsors gas and sends calls.
[Planner options and ordering](sdk.md#multichain-catch-up)
See [multichain delivery](multichain.md) and [PQ recovery](post-quantum.md).

### Authority in scope

Only the PQ reserve and the irreversible transition to PQ mode synchronize.
This design cannot revoke an individual classical signer, spend funds, install
a general module or upgrade a copy through an L1 proof. Classical changes still
use the signed `config` or `updateAndSpend` path. A future classical protocol
would need a separate authenticated configuration head, each signed `UpdateBlock`
in exact 16-bit `updateNonce + 1` order without wrap, current curve and reserve
openings, two current votes, operation-specific checks and incoming-key proofs.
It would reconstruct the new slots, salt, `X` and `c`, check the previous commitment,
write the new commitment and nonce together and reproduce recovery events such as
`KeyChanged` and `Discover` where applicable. A PQ sequence number conveys none of this.

## 2. Identity and enrollment

**[Implemented]** Account reconstruction, birth-opening verification, and counterfactual/birth-matching L1 clone enrollment in `GlauxKeystoreAnchor` and `scripts/tools/verify_l1_l2_proof.py`. **[Proposed / Research]** Reference-rollup bootstrap enrollment from settled L2 outputs.

### Reconstruct the account

Pin the qualified deployment profile, including the implementation address and
runtime hash, its dependencies, the deterministic deployment proxy `NICK` and
the implementation-specific clone creation hash. [`GlauxEntry`](../src/GlauxEntry.sol)
orchestrates creation and initialization. The CREATE2 deployer is `NICK`
(`0x4e59b44847b379578588920cA78FbF26c0B4956C`). Follow
[`GlauxCommit`](../src/lib/GlauxCommit.sol) and [`GlauxCodec`](../src/lib/GlauxCodec.sol).

```text
pqRoot    = birth.opening.pqRoot = GlauxCommit.pqRoot(pqEpoch, keyIds)
X         = commitX(pqRoot, bytes32(0))
hybrid    c = commitC(n, slotHashes, X)                         // n = 3 or 4
native PQ c = commitPqBirth(X, module, codeHash, initPolicyHash) // n = 0
INIT_HASH = keccak256(cloneInitCode(implementation))
account   = last20(keccak256(0xff || NICK || c || INIT_HASH))
```

The configuration salt is zero at birth. The CREATE2 salt is `c`. Proof bytes
are outside `c`. Use the 62-byte creation code for the 52-byte runtime, with the
implementation embedded. Require exact agreement with `birth.opening.c`, the entry
commitment if present and the requested account. Address equality alone supplies
only the 160-bit address binding.

Parse the complete length-delimited `BirthSegment` under [§5.8](spec/spec-part-02.md#58-atomic-creation-with-full-proofs).
Require exact consumption, correct tags, lengths, indices, salt, mask and epoch,
distinct valid classical keys matching their slot hashes, each classical birth vote
in its proper domain and one account-bound birth proof per nonzero PQ fingerprint.
Reject duplicate nonzero fingerprints. Hybrid birth uses epoch zero for an empty
reserve and one otherwise. Native PQ birth requires epoch one, at least two
fingerprints and a valid module triple, and starts in PQ mode. This first profile
requires **at least two fingerprints at birth**. Copies that needed `INIT_RESERVE`
remain on direct delivery pending a separately verified bootstrap for those updates.

### Establish a common starting point

The implemented anchor verifies the birth-derived address and two birth-reserve
votes. When the L1 address has code, it also compares the runtime to
`CLONE_RUNTIME_HASH` and reads the live `state()` and `pqRoot()` from the clone.
A deployed bare clone with `liveState == 0 && liveRoot == bytes32(0)` enrolls
under the same counterfactual rule as an undeployed address. Any other deployed
clone must match the birth opening, which excludes copies that rotated their
reserve or migrated since birth. Enrollment alone gives no assurance about
current reserves on other chains. [Anchor check](../src/modules/GlauxKeystoreAnchor.sol#L282)

The proposed bootstrap below adds a one-time settlement dependency for a profile
that enrolls from the current reserves of reference rollups.

1. Pin a nonempty set of reference rollups and their canonical settlement verifiers
   in the immutable anchor profile. Every reference copy must be initialized.
   A submitter cannot choose the reference set or omit a member. On each reference
   copy require a qualified core and an explicit enrollment authorization by two
   current PQ keys over the same account, profile, anchor and proposed initial head.
   The core checks its live mode and full root and records consent against that
   state. A reserve, mode or route change invalidates pending consent locally.
2. On L1 verify each consent and the corresponding account state against the
   **latest settled output** recognized by the pinned settlement contract at execution.
   Require final settlement under that rollup's rules, including dispute resolution
   where applicable. Prove the output-to-state binding, clone and implementation
   identity, `ANCHORED`, route and code pins, full root, mode and consent in that
   same state. Reject stale outputs, missing proofs, unsupported upgrades or disagreement.
   A generic RPC response or a proposed output is insufficient. Without this verifier
   the profile cannot enroll.
3. Starting at the verified birth, replay every intervening reserve certificate
   and any migration with the original account-bound digests, openings, quorum,
   possession and policy checks of [§6](spec/spec-part-02.md#6-post-quantum-reserve).
   Hash the ordered semantic steps into the enrollment history. Require the exact
   terminal root, epoch and mode on every reference copy and any initialized L1 copy.
   Verify the enrollment pair against that **terminal** reserve. Require an empty
   anchor and install the initial commitment once. For an initialized L1 copy
   this installation and [handover](#atomic-l1-handover) must succeed together.
   Never reset the record from birth.
4. Each destination independently joins with a fresh current local PQ pair binding
   its chain, account, core and verifier pins, anchor, initial commitment, authenticated
   tip, local state and a checked one-use join nonce. Verify descent from the signed
   initial commitment, compare the live opening and mode with the finalized tip
   and install the cursor atomically. A lagging copy first catches up by native
   authorized operations. Reject conflicts under [§4](#4-destination-acceptance-and-reconciliation).
   Matching addresses never imply enrollment.

Settlement can lag live changes. No proof discovers every copy or every unpublished
certificate. Check the signing journal for conflicts before enrollment. An unknown
or more recent branch cannot be overwritten by enrolling elsewhere. Unlisted copies
have no sync authority or protection until they independently join. If no settled
reference exists, use native creation and recovery first.

## 3. One PQ authorization rule for every L1 state

**[Implemented]** Permissionless `enroll`, `publishCheckpoint`, commitment/vote rules, and single-slot head storage in `GlauxKeystoreAnchor`. **[Proposed / Research]** Atomic L1 handover with a qualified replacement core.

`GlauxKeystoreAnchor` is an immutable, permissionless verifier with no administrative
write path. A classical quorum can make the clone call arbitrary contracts.
Consequently **`msg.sender == account` grants no authority**. Whoever submits the
transaction, including the clone, must supply the same PQ evidence. The anchor
checks it independently against its stored head. No caller-supplied mode or root,
ERC-1271 result, event or module assertion can substitute for that check.

`enroll` accepts an undeployed address or a bare clone deployed through `NICK`.
For any deployed account, the anchor checks the pinned clone runtime and reads
`state()` and `pqRoot()` with static calls that must each return exactly 32
bytes. Zero state and zero root identify a bare clone and preserve
counterfactual enrollment. An initialized clone must match the birth mode and
reserve root.

`publishCheckpoint` applies the same runtime and getter checks to a deployed
account. For an initialized clone, the live PQ mode and root must match either
the stored predecessor or the proposed successor. This allows the anchor to
catch up after a matching native L1 change. If a native rotation leaves the
live state outside those two endpoints, the old reserve cannot advance the
anchor along the divergent step.

### Commitments and votes

Use fixed, distinct type tags and canonical `abi.encode` for every hash below.
`H` denotes Keccak-256 of that encoding. Bind the profile to the exact deployment,
reference set, verification rules and version. Use the Ethereum chain ID (1 for
mainnet), the actual anchor address and the derived account in the domain.

```text
D   = H(DOMAIN, version, l1ChainId, anchor, account, profileHash, c, INIT_HASH)
S   = (bool modePq, uint32 pqEpoch, bytes32 pqRoot)
C0  = H(ENROLL, D, uint64(0), historyHash, S0)
Ci  = H(STEP, D, uint64(i), Cprev, Sprev, action, Snext, policyHash)
vote = H(AUTHORIZE, D, Ci)
incoming(j) = H(POSSESSION, D, Ci, uint8(j), newIds[j])
```

Define the history hash by folding from `H(BIRTH, D, birthState)` with
`H(HISTORY, priorHash, action, Sprev, Snext, policyHash)` per verified step.
The policy hash commits to the complete migration triple, and is zero for a
rotation. Enrollment signs `H(CONSENT, D, C0)`. Require separate tags for joining,
handover and reconciliation. Use Pure SLH-DSA-SHA2-128s with empty context on
each exact 32-byte digest. These are **new** votes. A native certificate or
`MIGRA` signature alone does not bind an anchor predecessor. Keep native signed
operations available for independent recovery.

For every pair, require an exact four-position reserve opening. Recompute the
nonzero full root from the 32-bit epoch and ordered IDs using `GlauxCommit.pqRoot`.
Require two to four distinct nonzero IDs among the four positions, allowing zero
vacancies. Check `0 <= a < b < 4`, distinct occupied seats and
`keccak256(pk) == keyIds[index]` for both 32-byte public keys before verification.
Require both exact-length signatures to pass the pinned verifier with exactly one
return word equal to one. Reject trailing data, failed calls and malformed replies.
Reproduce the account binding explicitly. [`GlauxChecks`](../src/GlauxChecks.sol)
uses its caller as the account on native paths, so calling it from the anchor
without adapting the digest would verify a different identity.

### Allowed steps

Require the submitted predecessor commitment, sequence, mode and full opening to
equal storage. Set `i = previousSequence + 1` with checked `uint64` arithmetic.
Verify the current pair over `vote` for the recomputed successor. There are two actions.

| Action | Exact successor |
|---|---|
| Reserve certificate | Keep mode. Increment `pqEpoch` by exactly one without `uint32` wrap. Validate the entire successor vector under the same uniqueness and quorum rules and compute its root locally. |
| `MIGRA` | Require classical mode. Set `modePq` to true. Preserve epoch, vector and full root byte for byte. This sync profile signs the all-zero module triple for built-in PQ spending. |

For a certificate, compute [`newKeyMask`](../src/lib/GlauxCodec.sol) against **all**
old positions. Require exactly one indexed `incoming(j)` proof in ascending order
for each nonzero ID absent from the predecessor, including a reintroduced ID.
Check its public key hash and SLH signature. A moved existing ID needs no new proof.
Apply pending certificates as separate ordered steps before migration. The final
reserve signs migration. Reject skips, repeats, mode reversal, other actions and
overflow. Exhausting the PQ epoch prevents another rotation. A mode-only step
still needs sequence capacity. Neither counter wraps or resets.

### One storage proof per head

Keep `mapping(address => AnchorRecord) anchors` at slot zero. At offset zero store
`W = H(HEAD, D, Ci, uint64(writtenAt))`, using the actual L1 write timestamp and
`C0` at enrollment. The signed predecessor is the state commitment `Cprev`.
The outer word authenticates publication time. A link or retry without a new
step must leave that word unchanged. Reserve zero for absence. Keep the sequence, current commitment,
state and association metadata separately for enforcement. Check consistency and
write atomically. Emit and publish enough data to reconstruct each preimage,
including the predecessor, action, vectors, timestamp and policy. Archive history
and signatures for catch-up. The current word alone cannot recover old openings.

This is a full-width 256-bit commitment with roughly [128 bits of generic classical
collision resistance](https://csrc.nist.gov/projects/hash-functions). For comparison,
`(uint8, bool, uint64, bytes32)` takes 42 B packed or 128 B as an ordinary ABI tuple,
before any selector or wrapper. Neither size describes this richer witness.
Under [EIP-2929](https://eips.ethereum.org/EIPS/eip-2929), storage warmth is transaction-local.
An existing nonzero slot can be cold on first access in a later transaction.
Measure access costs separately from zero-to-nonzero and replacement writes.

### Atomic L1 handover

**[Proposed / Research]** Handover between `GlauxKeystoreAnchor` and a qualified replacement core is a design specification; no replacement core currently implements it.

The following handover rules apply to a qualified replacement core.
Classify the L1 address **at execution** on enrollment, handover and every write.
For an address with code, check the exact clone runtime, implementation code
and `initHash()` before trusting the immutable views `state()`, `pqRoot()` and
`module()`. Require successful, exact-size returns. Reject foreign code, invalid
flags, a set execution lock, inconsistent slots and unqualified routes.

| L1 state | Rule |
|---|---|
| Undeployed | With no code and no prior association, allow the enrolled counterfactual record to advance by [§3](#allowed-steps). Deployment must still satisfy CREATE2 creation rules. |
| Bare clone | Anyone can deploy through `NICK`. Require the exact clone, zero state, zero root and empty route. With `ANCHORED` clear, keep the same counterfactual rule. |
| Initialized base | `ANCHORED` is set and `UPGRADED` is clear. Require reconciliation and the PQ-authorized upgrade in [§7](#7-integration-through-a-qualified-replacement-core) before linking. Suspend independent anchor writes pending handover. |
| Upgraded | Require both flags, the qualified destination, epoch and runtime hash. Link once or check the existing association and cursor. A route change requires fresh checked handover to the qualified successor. |

The association is one-way. Never infer a return to counterfactual operation from
missing code, a cleared flag or a failed call. Permissionless initialization can
delay linking. It cannot grant the initializer a signing right or reset the record.

1. Serialize per account with a reentrancy guard. Compare the expected association,
   head and live classification. For a first link, bring the clone to the exact
   authenticated anchor history using native signed steps. If it is ahead, validate
   the missing [§3](#allowed-steps) packets in order against the stored head and stage only the
   matching prefix through its live state. Reject a fork. For enrollment with a
   deployed copy use the agreed `C0`. Never transplant a root into a bare clone.
2. In one transaction initialize through `GlauxEntry` if needed, finish any required
   catch-up and tag-zero upgrade, then verify a current PQ pair over
   `H(LINK, D, oldHead, agreedHead, agreedState, priorRouteHash, newRouteHash, linkNonce)`.
   Use zero for an absent old head or association. Bind each route hash to
   address, epoch and code hash. Consume the checked
   per-account link nonce once. Require the exact agreed root, mode and qualified
   route in the clone. The replacement core verifies the matching link and writes
   its cursor. Re-read all postconditions and commit the association and anchor
   head together. No partially linked state is usable. Long histories may be
   prepared in separate native calls, with final agreement rechecked at link time.
3. Once linked, require both cursors and the clone state to match the predecessor.
   The anchor validates [§3](#allowed-steps), exposes only that exact pending transition to the
   linked core during the guarded call and checks the resulting cursor, state
   and route before committing. The core admits only the pinned anchor for this
   L1 callback and checks the pending digest and predecessor itself. A local
   emergency step instead uses the reconciliation rule below. Any mismatch,
   nested write or failed callback rolls back the transaction.

A bare deployment racing a submission leaves the same authority. If initialization,
rotation or upgrade wins first, reclassify and require the matching handover or
revert. If the anchor write wins, the handover must use the new head. The existing
base clone has no anchor hook. Until linked it can act locally and may diverge.

## 4. Destination acceptance and reconciliation

**[Implemented]** Monotonic checkpoint import, L1 block refresh, and `effectiveStateWithBlock` in `GlauxL2KeystoreAdapter`. **[Proposed / Research]** Replacement-core cursor reconciliation and two-branch fork rejoining.

The mirror accepts a newer checkpoint epoch from a strictly higher L1 block and
keeps PQ mode latched. A proof of the same checkpoint hash at the same epoch
from a strictly higher L1 block refreshes only `l1BlockNumber`. A proof at the
same epoch with a different hash or a block height at or below the stored height
reverts with `StaleCheckpoint`. Consumers can call
`effectiveStateWithBlock(account)` to read the state and the L1 block that proves it
in one call. An all-zero result means the mirror has no proof. Compare that L1
height with a trusted reference height to enforce a maximum mirror age.
`updatedAt` is the checkpoint's write time. Read the mirror at a finalized
destination block when using its state for an irreversible decision.

A replacement core would also reconcile its local state with the mirror.
Store the enrolled domain, initial commitment, last applied `(sequence, Ci, Si)`
and last finalized execution block number and hash in dedicated extension storage.
Keep a digest of subsequent local PQ steps. Do not compare the 64-bit sequence
with the 32-bit `pqEpoch` embedded in the reserve opening.

1. Require the finalized proof in [§5](#5-what-proves-ethereum-finality) for this account and profile. Reject a lower
   block number, a different hash at equal height or a lower sequence. An identical
   head at equal sequence is an idempotent no-op only if local state still agrees.
   Different commitments at equal sequence are a conflict. The same execution
   block cannot authenticate two different words for this account.
2. Open the proven word and supply the contiguous ordered steps from the stored
   cursor. Check exact increments, action rules, policies, openings and each
   predecessor commitment and root. Recompute the hash chain to the proven tip.
   Only the pinned anchor's verification of the committed steps permits omitting
   repeated SLH checks. Missing links, unsupported formats and over-limit witnesses
   fail closed. Use authenticated intermediate checkpoints or native catch-up for
   long gaps. Never accept an unproven prefix as a finalized tip.
3. Under a local guard, compare live mode and full root to the expected state.
   Apply only the unmatched suffix. Recheck before writing. Commit the cursor,
   state changes and recovery events atomically. No step clears `MODE_PQ`.
   A proof authenticates a point in history. It cannot prove there is no newer
   finalized update. Fetch the newest available proof and continue monitoring.

For each standalone rotation before migration, require a fresh local `HashOpening`.
Check its reserve against `PQ_ROOT_SLOT` and its classical commitment against
`ROTATED` and the stored high 192 bits. Preserve local slot hashes, `n` and salt.
Recompute `commitC(n, slotHashes, commitX(newRoot, salt))` and write via
`withCommitment` together with the full new root. Preserve the nonces. After
migration use only the PQ opening and leave the classical commitment untouched.
For an atomic group of up to four rotations followed by migration, verify them on PQ
openings alone as in [`GlauxCold._migra`](../src/GlauxCold.sol). Latch mode on
the final unchanged migration root. Emit `PqChanged` per rotation and `Migrated`
with the authenticated triple on the flip. Classical key changes cannot veto
that migration by changing the local salt.

### Local emergencies and forks

Local PQ operations remain available without contacting L1. On a linked copy
record each native step's predecessor, successor, action and policy in order,
starting at the last cursor. Preserve the native signature checks. If the proven
path has that **exact** local prefix, authenticate the prefix against the journal,
skip its already executed effects and apply the remainder. For a linked L1 copy
the anchor must first verify the corresponding [§3](#allowed-steps) authorizations and confirm
the live result atomically. A shorter proof must never undo a local step.

For example, two certificates from epoch 7 can produce different roots at epoch 8.
A later epoch 9 on one branch says nothing about descent from the other. Stop
automatic sync on a missing journal, incompatible mode or policy, or any fork.
No last-writer rule, epoch maximum or unconditional mode OR resolves it.

To rejoin, first use independently authorized native certificates on each branch
(and [§3](#allowed-steps) packets on the anchor branch) to reach the same fresh vector at the same
epoch, with matching mode and compatible policy. Advance the shorter history
one valid step at a time. Never undo migration. Require explicit reconciliation
votes from **both original branch quorums** over both head commitments, the local
journal digest, destination, agreed successor and a one-use reconciliation nonce.
Verify both paths, the finalized anchor tip on L2 and a fresh join by the resulting
quorum. Rebind the cursor atomically without reverting any state. For a divergent
linked L1 copy, stage the anchor path and perform the same checks in the guarded
handover transaction. If a quorum, proof or compatible path is unavailable, the
copy stays unsynchronized. No administrator can select the winning branch.

## 5. What proves Ethereum finality

**[Implemented]** OP Stack (`GlauxOpStackL1StateRootOracle`) and Arbitrum (`GlauxArbitrumL1StateRootOracle`, `GlauxArbitrumL1BlockHashPusher`) header/root verification, bounded RLP header decoding (`GlauxL1Header`), and Ethereum account/storage MPT proof verification (`GlauxL2KeystoreAdapter`, `scripts/tools/verify_l1_l2_proof.py`, `@glaux-eth/sdk`).

The OP Stack and Arbitrum oracles authenticate L1 roots through the destination
rollup's derivation. A root can be cached and used within a destination block
before Ethereum finalizes the associated data. A reorg that removes the
authenticated origin or delayed-inbox message also removes its derived cache and
mirror writes. Rely on an import, including a PQ mode latch, only after the
destination block has finalized under the chain's derivation rules. Treat safe
and unsafe observations as provisional, especially when making decisions outside
the destination chain. A fixed number of confirmations or elapsed seconds gives
no finality guarantee.

### OP Stack proof path

On Base and other OP Stack chains that settle directly on Ethereum, submit the
RLP execution header of the current L1 origin to
[`cacheL1Origin`](../src/modules/GlauxOpStackL1StateRootOracle.sol).
The oracle checks its Keccak-256 hash against `L1Block.hash()` at
`0x4200000000000000000000000000000000000015`, checks fields 8 and 11 against
the predeploy's `number()` and `timestamp()`, then caches its state root
(field 3). The constructor checks that the predeploy serves a nonzero hash.
[OP Stack predeploys](https://specs.optimism.io/protocol/predeploys.html)

Qualify the destination's configured parent chain before using this path for
Ethereum proofs. On an OP Stack L3 whose `L1Block` reports an L2 parent, the
origin authenticates that parent's state. An Ethereum proof would need a separate
authenticated path from Ethereum through the L2 parent.

If the origin advances before the transaction executes, use the new origin and
regenerate the proof at that block. Successful cache entries are write-once and
may be used later with historical proofs. A submitter can batch cache and import
in one transaction. Follow the receipt through destination finality. OP Stack
derives finalized L2 blocks from finalized L1 data.
[OP Stack derivation](https://specs.optimism.io/protocol/derivation.html)

Both rollup oracles share a bounded header reader. It checks the canonical outer
list, a maximum of 1,024 bytes, at least 15 byte-string fields, a nonzero 32-byte
state root and canonical 64-bit block number and timestamp. Appended fork fields
are skipped as canonical byte strings. The caller still needs to authenticate
the header hash independently when using the Python or SDK decoder.

### Ethereum account and storage inclusion

Use [`eth_getProof`](https://eips.ethereum.org/EIPS/eip-1186) at the authenticated
execution block to obtain witnesses. Treat providers as untrusted.

```text
accountPath = keccak256(bytes20(anchor))
storageKey  = keccak256(abi.encode(account, uint256(0)))
storagePath = keccak256(abi.encodePacked(storageKey))
```

Verify the Ethereum account trie path under `stateRoot`. Decode the four-field
account, require the pinned immutable anchor code hash and extract `storageRoot`.
Verify the storage trie path under that root. Decode the canonical RLP integer,
left-pad to 32 bytes and compare with the recomputed nonzero `W`. Enforce
canonical lengths, node references, hex-prefix paths, complete key consumption
and bounded proofs. Reject absence, wrong keys, duplicate or unused witness data
and malformed or truncated nodes.
The Python offline verifier also checks `writtenAt <= executionTimestamp`.

Use archive state if the cached block is outside a provider's proof retention
window. If a historical witness is unavailable, obtain a newer authenticated root
and prove the head at that newer block. The current head's storage slot only
contains the latest update.

## 6. Optional provisional pause

**[Proposed / Research]** No contract implements provisional classical pausing; `GlauxL2KeystoreAdapter` exposes only imported state and L1 block height.

A future replacement core could use an authenticated OP origin
([§5](#5-what-proves-ethereum-finality)) to pause classical spending while the
destination block is provisional. The current mirror exposes the imported state
and L1 height. It has no account spending controls.

- Accept only the immediate next `MIGRA` from the exact synchronized classical
  predecessor, with no pending local changes. Verify its [§3](#allowed-steps) commitment and the
  proven write timestamp. Disable this feature unless the chain's clock rules
  support a checked origin-to-L2 deadline.
- Store a consumed migration ID and deadline in dedicated, namespaced extension
  slots. Use `H(PAUSE, D, Cprev, Ci)`, excluding the witness and timestamp.
  Atomically consume it once and allow at most one provisional pause per enrollment.
  Require `writtenAt <= originTimestamp <= block.timestamp < writtenAt + 2700`
  with checked arithmetic. The authenticated L1 write time fixes the 45-minute
  deadline even if later origins contain the same word. Reject stale or future
  evidence. No reproof, re-inclusion or early clearance refreshes the deadline.
- While active reject classical spend, combined update and spend, configuration,
  classical module and session actions, executor and fallback bypasses. Fail
  classical ERC-4337 validation without prefunding, recheck at execution even for
  previously validated calls, and return ERC-1271 failure for classical signatures.
  Keep read-only discovery, receipt of assets, finalized sync and eligible local
  PQ certificates, `MIGRA`, PQ spending and PQ-authorized recovery available.
- Expire by local time even if L1 stalls or reorgs. Allow early clearance by a
  fresh current PQ pair bound to the pause ID or by successful migration. Keep
  the consumed marker across clearance and compatible upgrades. On an L2 reorg
  the marker can roll back with the pause. Revalidate canonical state.

The pause changes neither the finalized cursor nor mode, reserve or nonces.
`LOCK` is bit 57, a transient execution guard in the state word. Never persist it
as a pause. A failed verifier call cannot be a prerequisite for native recovery.

## 7. Integration through a qualified replacement core

**[Proposed / Research]** Core upgrade dispatch (`SEL_UPGRADE`) and the 8-slot return guard are implemented in the frozen `v0.6.0` core (`GlauxAccount`), and `GlauxCoreReplacementV2` provides an opt-in pluggable verifier core, but `syncFromL1(bytes)` and `GlauxL1SyncVerifier` remain design proposals.

[`GlauxAccount`](../src/GlauxAccount.sol) pins `GlauxCold` by immutable address
and constructor-checked runtime hash. Direct calls to the cold runtime revert.
An existing clone keeps its address through the following [§8 upgrade](spec/spec-part-03.md#8-code-upgrades).

1. Submit `SEL_UPGRADE` tag `0x00` on an anchored, unlocked copy. Require the
   current full PQ opening, two distinct reserve signatures, increasing 32-bit
   upgrade epoch, nonzero unexpired deadline, destination and runtime hash under
   the existing account-bound upgrade digest (`curveConfig = 0`, no chain ID).
   Enforce admissibility, excluded targets and clone-template checks. The account
   probes `glauxCoreUpgradeLayout()` by 30,000-gas static call for exactly one
   `CORE_LAYOUT` word. A layout response alone cannot establish qualification.
2. The immutable dispatcher sets `UPGRADED` and installs the core address, epoch
   and hash in `MODULE_SLOT` and `MODULE_HASH_SLOT`. On first upgrade in PQ mode it
   preserves the old scheme in the separate PQ scheme slots. On first classical
   upgrade it clears `INIT_POLICY_SLOT`. Later upgrades replace the same route.
   The path is clone → immutable implementation → current replacement core.
3. Put a collision-checked new `syncFromL1(bytes)` selector in that replacement.
   Unknown calldata can reach it through fallback. Require zero value, anchored,
   upgraded and unlocked state even for self-calls, the expected delegate context,
   route and authenticated opt-in. The core makes a bounded `STATICCALL` to a
   pinned external `GlauxL1SyncVerifier`. Check code identity, exact return shape,
   chain, account, domain, proof tier and all [§4](#4-destination-acceptance-and-reconciliation) conditions before committing.
   A verifier cannot delegate into the account or choose storage writes.

### Frame integrity and scheme isolation

Follow [the eight-slot return guard](spec/spec-part-02.md#module-frame-return-guard).
Preserve the module word and hash, publication slot and initialization policy.
Keep bits 57–63 fixed on return, never clear bit 56 and require a nonzero root.
When already in PQ mode, preserve every state bit above the low 40 and respect
the bounded nonce step (at most 255). Sync itself leaves the spend and update
nonces unchanged. A classical-mode certificate may rebuild the high commitment
as in [§4](#4-destination-acceptance-and-reconciliation). Do not write a new initialization policy through a delegated frame.

Use `PQ_SCHEME_SLOT` and `PQ_SCHEME_HASH_SLOT` for the optional scheme. Ordinary
replacement frames must leave unused upper bits zero and respect the guard's
bounded 32-bit epoch delta (at most 255). At zero delta preserve both words.
A positive step requires a valid address/hash pair. For the zero-triple migration
require an empty, epoch-zero scheme and zero initialization policy, and leave
them empty. Do not erase an installed scheme during a reserve-only update.
Native `MIGRA` and `pqSetModule` retain their own signed policy and epoch checks.
Reject incompatible policies for sync.

Tag `0x01` remains under immutable classification and can reach the scheme
directly in PQ mode. Its frame must preserve the scheme and root. Qualify every
reachable scheme for current-root checks and isolation of sync storage. The
eight-slot guard does **not** protect extensions. Authenticate first initialization
independently of any pre-existing extension bytes, isolate namespaces and reject
untrusted prior writers or incompatible upgrade histories. Require explicit
continuity checks on later upgrades. An arbitrary PQ-authorized replacement can
break extension guarantees. Only qualified routes are in scope.

Test the replacement's native SLH spend, local migration, certificate recovery,
publication, reentrancy, EntryPoint and stale-operation checks and ERC-1271 static
relay. An [ERC-7579 adapter hook](../src/modules/Glaux7579Adapter.sol) can guard
only operations routed through it. It cannot enforce this protocol on the native
entrypoints of an unmodified base copy.

## 8. Other delivery channels

**[Implemented]** Arbitrum One and Nova L1-pusher and L2-oracle contracts (`GlauxArbitrumL1BlockHashPusher`, `GlauxArbitrumL1StateRootOracle`). **[Proposed / Research]** Scroll, Linea, ZKsync, ERC-7888, ERC-7786, and RIP-7755 adapters.

Treat each route as a candidate for qualification. Pin the source chain, anchor,
relay code, bridge version, canonical destination messenger or alias, receiver
and destination chain. A relay that pushes a head must read the anchor itself. Bind account,
domain, sequence, commitment, destination and message ID in the payload.
Authenticate both the immediate transport and original sender. Deduplicate
successful deliveries and enforce [§4](#4-destination-acceptance-and-reconciliation) even across different message IDs.

A push can announce a head. For permanent sync require the [§5](#5-what-proves-ethereum-finality) finality chain
and inclusion of that same head, verified on the destination or by a pinned
verifier whose authenticated finalized result the canonical channel transports.
In the latter case authenticate the verifier's exact output and source block,
including finality of the referenced state, independently of relay submission.
Without a qualified finality path, treat messages as discovery hints only.
A bridge receipt, alias or sequencer assertion alone cannot latch mode.

### Arbitrum One and Nova

Deploy one [L1 pusher and L2 oracle](../src/modules/GlauxArbitrumL1StateRootOracle.sol)
per destination. Deploy the Ethereum pusher first with the destination's canonical
Delayed Inbox. The published address for Arbitrum One is
`0x4Dbd4fc535Ac27206064B68FfCf827b0A60BAB3f`. For Nova it is
`0xc4448b71118c9071Bcb9734A0EAc55D18A153949`.
[Arbitrum contract addresses](https://docs.arbitrum.io/arbitrum-essentials/reference/contract-addresses)

Deploy the oracle on that destination with the pusher address. Its constructor
checks `ArbSys.arbChainID()` against `block.chainid`. Deploy the adapter with the
oracle address and pin the resulting runtime hash. Verify the pusher code, its
Inbox and the destination parameters as part of deployment qualification.
[Nitro ArbSys implementation](https://github.com/OffchainLabs/nitro/blob/master/precompiles/ArbSys.go)

For Ethereum proofs, qualify that the destination's direct parent is Ethereum
and that the pinned Inbox lives there. For an Arbitrum L3 with an L2 parent,
the native retryable route authenticates messages from that L2. An Ethereum
proof would need a separate authenticated Ethereum-to-parent hop.
[Parent-to-child messaging](https://docs.arbitrum.io/arbitrum-essentials/bridging/cross-chain-messaging)

1. Call `pushL1BlockHash` with the L2 oracle, `refundTo`, an L1 block within Ethereum's
   256-block `BLOCKHASH` window and the retryable gas parameters and payment.
   The pusher derives the hash and submits it to the Inbox. The caller supplies
   no root or hash. Both addresses must be nonzero. The pusher passes `refundTo`
   to `createRetryableTicket` for both refund addresses. The Inbox aliases
   parent-chain contract addresses to their child-chain aliases, so choose a
   `refundTo` whose resulting child-chain beneficiary you can control.
   [Inbox refund aliasing](https://docs.arbitrum.io/build-decentralized-apps/troubleshooting-building)
2. The retryable calls `receiveL1BlockHash` from the pusher's L1-to-L2 alias.
   The oracle pins that alias and records the hash once per height. A repeated
   identical delivery succeeds without changing it.
3. Anyone can call `cacheL1Header` with the matching RLP header. The oracle
   checks the recorded hash before publishing a root. Submit the anchor account
   and storage proofs to the mirror and wait for destination L2 finality covering
   the delayed-inbox message and the mirror import.

The canonical Inbox and Nitro rules are part of the trust boundary. Track ticket
creation, redemption and mirror application independently. The `ticketId` in the
pusher's `L1BlockHashPushed` event is the delayed message number returned by the
Inbox. Use the L1 transaction receipt with the Arbitrum SDK to obtain the L2
retryable creation hash for `ArbRetryableTx.redeem`.
[Nitro Inbox interface](https://github.com/OffchainLabs/nitro-contracts/blob/main/src/bridge/IInbox.sol)
[Arbitrum SDK retryable ID derivation](https://github.com/OffchainLabs/arbitrum-sdk/blob/main/packages/sdk/src/lib/message/ParentToChildMessage.ts)

Failed auto-redemption can be retried while the ticket is live. A refund
beneficiary can cancel a ticket, and if necessary a submitter can send another
ticket while the L1 hash is still available. Force inclusion can advance
ordering, and redemption still needs sufficient gas. Qualify derivation, data
availability and administrative assumptions per chain.
[Arbitrum retryables](https://docs.arbitrum.io/how-arbitrum-works/deep-dives/l1-to-l2-messaging)
[Delayed Inbox force inclusion](https://docs.arbitrum.io/how-arbitrum-works/deep-dives/forced-transactions)

### Scroll, Linea and ZKsync

| Candidate | Source authentication and delivery | Failure handling |
|---|---|---|
| [Scroll](https://docs.scroll.io/en/technology/bridge/cross-domain-messaging/) | Send via `L1ScrollMessenger`. Require the pinned [`L2ScrollMessenger`](https://github.com/scroll-tech/scroll-contracts/blob/main/src/L2/L2ScrollMessenger.sol) as caller and its in-call `xDomainMessageSender()` equal to the L1 relay. | Check relay outcome. For eligible gas failures use `replayMessage` with revised gas and fees under that messenger version. A queued transaction can fail. |
| [Linea](https://docs.linea.build/reference/smart-contracts/messageservice/l2/v1/l2messageservicev1) | Dispatch through the authorized L1 message service. Require the destination message service as caller and its in-claim `sender()` equal to the L1 relay. | Track message availability and successful `claimMessage` delivery. Arrange a manual claim if needed. After failure check claimability, fees and service restrictions before retrying. |
| [ZKsync](https://docs.zksync.io/zksync-protocol/contracts/l1-contracts/l1-ecosystem-contracts) | Request a funded priority transaction with `BridgeHub.requestL2TransactionDirect` for the correct chain. Require the [expected aliased contract sender](https://docs.zksync.io/zksync-protocol/contracts/l1-contracts) for that direct route. | Track the priority operation and L2 execution result. Check gas and pubdata limits, expiry rules and refund destination. Submit a fresh request if necessary. |

[Native EraVM CREATE2](https://docs.zksync.io/zksync-protocol/era-vm/differences/evm-instructions)
uses different deployment inputs and address derivation. The
[EVM interpreter](https://docs.zksync.io/zksync-protocol/era-vm/evm-interpreter/overview)
supports Ethereum-style address derivation for EVM bytecode. Verify the actual
deployer, initcode, address, runtime pins, execution semantics and pricing on
the selected route before assuming compatibility.

For each bridge, qualify replay windows, expiry or lack of expiry, version
changes, pauses and retry procedures. Rebuild stale proofs and reconcile the
destination after failures. Neither queue admission nor forced inclusion ensures
successful execution. `eth_getProof` supplies Ethereum witnesses only.

### Standards to evaluate

- [ERC-7888](https://eips.ethereum.org/EIPS/eip-7888) describes storage-backed
  message broadcasting and verification against state commitments. It supplies
  no universal `blockHash(uint256)` oracle.
- [ERC-7786](https://eips.ethereum.org/EIPS/eip-7786) defines cross-chain gateway
  and recipient interfaces including `sendMessage` and `receiveMessage`. Qualify
  the gateway, source encoding, authentication and delivery semantics separately.
- [RIP-7755](https://github.com/ethereum/RIPs/blob/master/RIPS/rip-7755.md)
  describes cross-L2 calls and fulfillment receipts with chain-specific proof
  validation. An anchor storage word is insufficient as a fulfillment receipt.

Each integration needs an explicit adapter and compatibility tests. None is a
dependency of the proposed OP proof path.

## 9. Measurements and qualification

**[Implemented]** Baseline SLH-DSA byte/gas figures and frozen `v0.6.0` candidate runtime sizes. **[Proposed / Research]** Engineering gas/byte targets and pre-activation qualification checklist for full replacement-core sync.

### Baseline bytes and gas

| Quantity | Evidence |
|---|---|
| Raw SLH-DSA signature | 7,856 B |
| Compact `PqSig` | 7,889 B including index and 32-byte public key |
| Compact `PqPair` | 15,778 B |
| Standalone ABI `verifyPure` calldata | 8,196 B for one public key, empty context, 32-byte message and signature |
| Direct zero-certificate `MIGRA` calldata | 15,999 B including selector, count, 132-byte opening, 84-byte triple and pair |
| Reference verifier corpus | 812,127–822,187 gas per call |
| Account-shaped verifier corpus | 763,405–899,985 gas per call across 39 signatures |
| Historical Osaka `v0.2.0` `MIGRA (0,0)` | 2,043,765 total gas including 1,768,025 execution gas |

See [encoding constants](../src/lib/GlauxConstants.sol), the
[account verifier call](../src/GlauxChecks.sol), [reference corpus](pq-aa-matrix.md),
[historical grid](spec/spec-part-01.md#43-continuous-integration-measurements)
and [calldata assertion](../test/migra/MigraCapGrid2p24.t.sol). For `k` certificates
and `q` incoming fingerprints the compact migration length is
`221 + 260k + 7,889 × (2 + 2k + q)` bytes.

For the two [`cell-k0-q0.json` signatures](../test/vectors/migra-grid/cell-k0-q0.json),
ABI-encode `verifyPure(bytes,bytes,bytes,bytes)` with `(pk, "", digest, sig)`.
The calls have 305 and 298 zero bytes respectively. The [EIP-7623](https://eips.ethereum.org/EIPS/eip-7623)
floor `21,000 + 10 × (zeroBytes + 4 × nonzeroBytes)` gives **339,690–339,900 gas**
for these standalone transactions. This floor varies with the bytes and is
compared with ordinary transaction cost, never added to it. Verifier frames and
historical transactions are separate measurements. Neither establishes current
end-to-end sync cost.

### Runtime budgets

The [candidate sizes](evidence.md#candidate-contract-sizes) correspond to the
frozen build. [`codehash.lock`](../codehash.lock) pins runtime templates.
For on-chain identity use the qualified runtime hashes after binding immutables.
The [candidate manifest](../deploy/glaux-k1-testnet-candidate.json) illustrates
the distinction. All candidate pins remain noncanonical.

| Contract | Runtime | Margin to 24,576 B |
|---|---:|---:|
| `GlauxAccount` | 22,956 B | 1,620 B |
| `GlauxChecks` | 21,687 B | 2,889 B |
| `GlauxCold` | 20,794 B | 3,782 B |
| `GlauxEntry` | 6,250 B | 18,326 B |
| `GlauxSlhVerifier` | 2,058 B | 22,518 B |

**Unmeasured engineering targets.** Aim for 100,000–250,000 execution gas and
3–6 KB of witness data for a single OP proof check. These estimates exclude
account integration and backlog processing. A full finality witness may exceed
both. A 9,000 B external parser budget is a design target. Compile and measure
the entire replacement core, anchor, verifier and each adapter independently
against EIP-170 and initcode limits. Existing cold-runtime headroom cannot be
spent on the new core.

Counterfactual enrollment must budget for all classical and PQ birth proofs,
settlement proofs, historical pairs and incoming-key proofs, enrollment votes,
storage and logs. A new anchor rotation alone requires `2 + q` SLH checks for
`q` incoming IDs. Include separate native authorizations, handover, proof
construction, L1 fees, L2 execution, data availability, bridge fees and retries
in comparisons. No measured sync price, savings ratio or universal gas bound
is available.

### Before enabling a profile

1. Test unauthorized clone calls, stale birth keys, omitted reference states,
   invalid openings and possession proofs, concurrent deployments and upgrades,
   partial handovers, local forks, nonce exhaustion and malicious extension writes.
2. Differential-test SSZ and RLP/trie parsing against consensus and execution
   clients. Include fork boundaries, missed slots, long non-finality, ring eviction,
   stale or forged relay context, reorgs, pause replay and failed redemption.
3. Exercise all account paths under the immutable guard, including direct scheme
   dispatch and native recovery with the verifier offline. Benchmark complete
   transactions on each fork. If a history exceeds the transaction cap, require
   verified staging with an atomic final check or leave that profile disabled.
4. Build a proof fetcher and external submitter that can archive openings, detect
   conflicts, retry and confirm finality. Publish reproducible vectors, bytecode,
   network assumptions and independent qualification results before activation.
