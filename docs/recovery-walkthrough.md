# Recovery and account lifetime walkthrough

This page walks through the lifecycle of a personal glaux account from creation through key rotations, device and cloud loss, independent recovery, and later use on an untouched network. Sections 1 to 4 follow a hybrid account (classical keys plus a post-quantum reserve). A native post-quantum account (`n = 0`, no classical key) follows the shorter path in [Native post-quantum accounts](#native-post-quantum-accounts-n--0). Normative byte layouts and validation rules live in the [Specification](spec/README.md).

A software-signer multi-testnet recovery demonstration across Ethereum Sepolia and Arbitrum Sepolia is published in [docs/proofs/issue-46/](proofs/issue-46/README.md). End-to-end recovery with real signing devices and on qualified networks remains open work in [evidence](evidence.md).

## 1. Account creation (`3` or `4` classical keys)

A holder chooses three or four classical keys of any supported key type (`P256_RAW`, `P256_WEBAUTHN`, `SECP256K1_RAW`, or `SECP256K1_EIP712`), plus zero to four post-quantum SLH-DSA-SHA2-128s fingerprints ([Specification §5.2](spec/spec-part-02.md#52-key-types)).

For a personal mobile setup designed for independent exit:

- **Everyday pair (`A` and `B`):** a device-bound phone key (`A`) and an end-to-end encrypted synchronized passkey (`B`).
- **Independent exit pair (`C` and `D`):** keep `C` outside the phone and cloud account from creation. Register `D` as slot 3 at creation, or add it later to a three-key account via `ADD` with two current votes and an incoming possession proof ([Specification §7.6](spec/spec-part-03.md#76-fourth-key-addition-and-removal)).

Before displaying the receiving address, the client collects every classical `BIRTH` proof and every non-zero `BIRTHPQ` proof into the `BirthSegment` and stores both `BirthSegment` and the public [recovery descriptor](client-guidance.md#optional-independent-exit-profile-and-recovery-descriptor) outside the signing devices ([Specification §5.8](spec/spec-part-02.md#58-atomic-creation-with-full-proofs)). With the deployment parameters for that release, the client can recompute the `CREATE2` address from the ordered initial typed keys, reserve fingerprints, and zero configuration salt.

## 2. Everyday spending and correlated-device limits

When the holder spends on a qualified network with `A+B`, the contract verifies two distinct slot votes and executes the ordered `CALL` batch ([Specification §7.1](spec/spec-part-03.md#71-native-spending)). All four classical slots carry equal authority: six pairs are valid, and `A+B` vs `C+D` are usage patterns rather than on-chain roles.

Because an unlocked phone or single app session may be able to trigger both `A` and `B`, two keys reachable from one device or one sync account form a single operational compromise domain (`two distinct keys` does not imply `two independent compromise domains`) ([Specification §10.4](spec/spec-part-04.md#104-limits-and-qualification-gates)). Keeping `C` and `D` outside that domain preserves an exit route if `A` and `B` are lost together.

## 3. Losing the phone, cloud passkey, and original wallet app

Suppose the holder loses access to the phone (`A`), the cloud passkey (`B`), and the original wallet app at the same time. The holder switches to a separately implemented recovery client using `C` and `D`:

```mermaid
sequenceDiagram
  participant U as Account holder
  participant M as Original wallet client
  participant I as Independent recovery client
  participant G as glaux account copies
  U->>M: Authorize ordinary operations with A and B
  M->>G: Submit operations on active networks
  Note over U,M: Phone (A), cloud passkey (B), and original app unavailable
  U->>I: Connect signers C and D and supply the account address
  alt Saved GLXC capsule
    U->>I: Load the capsule
    I->>I: Verify the descriptor and checkpoint lineage
    I->>G: Read account code and storage at one canonical EIP-1898 block
    I->>I: Compare the capsule with the pinned state
  else Historical reconstruction
    I->>G: Read state(), pqRoot(), and ordered Configured/KeyChanged/PqChanged logs
    I->>G: Fetch the signed transaction calldata located by the logs
    I->>I: Verify BirthSegment and signed history match the on-chain commitment
  end
  U->>I: Sign two sequential REPLACE blocks (A->E, then B->F) with incoming PoPs
  I->>G: Deliver replacements on funded networks via config or updateAndSpend
  Note over U,G: Same address, new active keys (E, F, C, D)
```

*End-to-end exit workflow ([evidence](evidence.md)). The independent recovery CLI (`scripts/recovery/cli.py`, schema `glaux.recovery-descriptor.v1`) exercises this flow and untouched-chain recovery across two local Anvil instances (`scripts/recovery/tests/test_e2e_anvil.py`), and a software-signer demonstration across Ethereum Sepolia and Arbitrum Sepolia is published in [docs/proofs/issue-46/](proofs/issue-46/README.md); real hardware signers and full network qualification remain open.*

Step by step:

1. **Locate the account and verify state.** Choose a path based on the records available ([Specification §7.9](spec/spec-part-03.md#79-recovery)).
   - *Saved capsule.* With a saved `glaux.recovery-capsule.v1` (GLXC), verify the descriptor and checkpoint lineage and compare them with account code and storage at one canonical EIP-1898 block, without historical logs or transaction calldata.
     In recovery-web, enter the account and network in panel 1, load the capsule in panel 7 and choose “Read the chain and compare”. A second independent RPC is optional. Both providers resolve the selected tag independently and must agree at the lower block, with at most 64 blocks of drift.
     Offline inspection cannot establish freshness and the browser does not verify imported signatures. Use the SDK’s `verifyRecoveryCapsuleLive` with a trusted genesis commitment for signature verification. See [Recovery capsules](sdk.md#recovery-capsules) and [Recovery web app](../apps/recovery-web/README.md#recovery-capsules).
   - *Known-address reconstruction.* Using the account address or saved `BirthSegment`, the independent client finds `Configured`, `KeyChanged`, and `PqChanged` events as locators, fetches their transactions, and rebuilds the current slot hashes, `updateNonce`, and `pqRoot()` at a pinned block from signed calldata (requiring an RPC with historical logs/calldata or a saved [recovery descriptor](client-guidance.md#optional-independent-exit-profile-and-recovery-descriptor)).
   - *Chain discovery by key.* Without either locator, the client queries `Discover(bytes32 indexed slotHash)` logs for `C` or `D` and runs the three pinned-block checks (canonical clone code, `ANCHORED` set and both `MODE_PQ` and `UPGRADED` clear, and active seat membership rebuilt from signed calldata) before trusting any candidate ([client guidance](client-guidance.md#12-verify-discover-candidates-before-trusting-them); implemented in `scripts/recovery/chain.py`).
2. **Replace both lost keys sequentially.** Because each `REPLACE` block changes one classical slot, replacing `A` and `B` requires two sequential `REPLACE` transitions ([Specification §7.4](spec/spec-part-03.md#74-key-replacement-and-deferred-delivery)):
   - At `u + 1`: `C` and `D` vote to replace `A` with `E`, with `E`'s incoming possession proof.
   - At `u + 2`: `C` and `D` (or `C` and `E`) vote to replace `B` with `F`, with `F`'s incoming possession proof.
3. **Deliver immediately on funded networks (and save history).** Submit both `REPLACE` blocks immediately via `config` (or `updateAndSpend`) on every funded network so lost keys are rotated out locally, and store the signed blocks durably before retiring `C` or `D`. Each delivered `REPLACE` emits `Discover` for the incoming key.

If the account started with three keys (`A`, `B`, `C`) and lost both `A` and `B`, `C` alone cannot replace them; recovery then requires two keys in a post-quantum reserve (`m >= 2`) via `MIGRA` ([post-quantum design](post-quantum.md#migra-who-when-and-what-changes)).

## 4. Years later: recovering funds on an untouched network

Suppose years pass, the holder retains `E`, `F`, `C`, and `D`, and funds arrive at the account's deterministic address on a compatible EVM network that has never seen a transaction for this account (the receive-only case).

```mermaid
flowchart LR
  B["Birth: A, B, C, D"] --> H1["Signed transition 1 (A to E)"]
  H1 --> H2["Signed transition 2 (B to F)"]
  H2 --> X["Current keys: E, F, C, D"]
  B -.->|"BirthSegment (reusable, zero salt)"| N["Untouched network copy"]
  H1 -.->|"Ordered signed block 1"| N
  H2 -.->|"Ordered signed block 2"| N
  N --> F["Current quorum accepted after replay"]
```

*Birth and signed transition artifacts—never the retired private keys of `A` or `B`—bring an untouched network copy forward ([evidence](evidence.md)). Each network applies the history independently.*

1. **Deploy and initialize from `BirthSegment`.** Any submitter calls `GlauxEntry` with the original `BirthSegment` recorded at creation; its `BIRTH` signatures carry no `chainId` and no expiry, so retired keys `A` and `B` are never needed again ([Specification §5.8](spec/spec-part-02.md#58-atomic-creation-with-full-proofs)).
2. **Replay ordered transitions.** Deliver the signed `REPLACE`, `ADD`, `REMOVE`, and any `INIT_RESERVE` blocks in strict `updateNonce` order via `config` or `updateAndSpend` (up to `255` classical blocks per call), and deliver reserve certificates in root order (1–4 per `pqCert` call or 0–4 at the start of `MIGRA`) ([Specification §7.4](spec/spec-part-03.md#74-key-replacement-and-deferred-delivery)).
3. **Operate with the current quorum.** Once the target network reaches the current configuration, the current quorum spends normally at the same address.

To create an untouched hybrid copy and migrate it atomically in one transaction, append signed `SEL_MIGRA` calldata to `GlauxEntry` ([post-quantum design](post-quantum.md#creating-and-migrating-in-one-transaction)).

### Native post-quantum accounts (`n = 0`)

A native `n = 0` account starts directly in `MODE_PQ` with two to four SLH-DSA-SHA2-128s fingerprints, zero classical slots, and no `MIGRA` or `publishConfig` path ([post-quantum design](post-quantum.md#native-pq-only-birth-n--0)):

- **Losing a reserve key.** With three or four fingerprints, two remaining keys replace a lost fingerprint via `pqCert`; with exactly two, losing one ends all built-in authority.
- **Locating and replaying.** Native accounts emit no `Discover` log, so retain the account address, `BirthSegment`, or [recovery descriptor](client-guidance.md#optional-independent-exit-profile-and-recovery-descriptor). On an untouched network, replay `BirthSegment` through `GlauxEntry`, then replay `pqCert` and `pqSetModule` calls in order (install chain-specific modules after birth to preserve identical addresses across chains).

## 5. Failure boundaries: when recovery stops

Two usable keys provide signing authority, not automatic discovery or guaranteed transport. Recovery halts if any of the following conditions breaks ([Specification §10.4](spec/spec-part-04.md#104-limits-and-qualification-gates)):

- **No account address and no `BirthSegment`.** `Configured`, `KeyChanged`, and `PqChanged` have no indexed fields. Hybrid copies in classical mode can be located by slot hash through `Discover`, subject to the three pinned-block checks in [client guidance](client-guidance.md#12-verify-discover-candidates-before-trusting-them); without the account address, `BirthSegment`, or a surviving classical key, locating a copy requires a full-chain `topic0` scan and candidate verification. Post-MIGRA and native `n = 0` accounts are never returned by `Discover` and require a retained address, `BirthSegment`, or [recovery descriptor](client-guidance.md#optional-independent-exit-profile-and-recovery-descriptor).
- **Missing `BirthSegment` or unpublished updates.** Pre-creation funds on an untouched network cannot be recovered if `BirthSegment` was never saved or published and the original keys are gone; unpublished signed updates lost with their signer cannot be reconstructed.
- **Pruned RPC history.** If retained artifacts are insufficient and no archival source has the missing logs or transaction calldata, reconstruction stops. A saved GLXC capsule lets the holder compare a known account with live state without logs. It cannot recover missing unpublished updates, discover an unknown account or replace signing authority.
- **Credential bound to a vanished WebAuthn domain.** Although the contract ignores `rpIdHash`, browsers and OS passkey managers bind platform passkeys to a relying-party domain; do not rely on a single-domain platform passkey for `C+D` ([verification matrix](evidence.md#verification-matrix)).
- **No native gas on the recovery network.** A submitter (another wallet, relayer, or eligible ERC-4337 bundler/paymaster) must cover network gas.
- **Conflicting branches (`equivocation`).** Signing two different updates for the same `updateNonce` or `pqRoot` forks networks irreconcilably.
