# L1→L2 Native State-Proof Keystore for Synchronized MIGRA and Multichain Revocation

> **Status.** glaux is an unaudited reference implementation. Release `v0.6.0` is an unbroadcast candidate for the local test bench only. The computed manifest in `deploy/glaux-k1-testnet-candidate.json` and the pins in `codehash.lock` are marked `canonical: false`. There are no chain deployment records (`chains: {}`). Do not use the candidate to hold real funds.

| Field | Value |
|---|---|
| **Issue** | Glaux #58 |
| **Status** | Draft Technical Design Specification |
| **Frozen Baseline** | Glaux `v0.6.0` (commit `d7dfcb46`, frozen for initial audit) |
| **Target Release** | Post-audit `v0.8+` |
| **Scope** | L1 canonical keystore anchor, rollup-native L1→L2 state-proof & message verification, permissionless multichain `MIGRA` / revocation propagation |

---

## Executive Summary

Glaux deploys personal `CREATE2` EIP-1167 minimal proxies (`52 B` runtime) at the same counterfactual address across Ethereum L1 and EVM L2 rollups. In `v0.6.0`, every chain maintains independent authorization state (`STATE_SLOT`, `PQ_ROOT_SLOT`). Propagating an emergency post-quantum migration (`MIGRA`) or compromised-key revocation across `N` networks via `@glaux-eth/sdk`'s `planMultichainFanout` requires `N` separate transactions, `N` gas payments, and `N` per-chain cryptographic authorizations.

This specification defines a minimal, governance-free L1 keystore anchor (`GlauxKeystoreAnchor`) paired with rollup-native L2 verification (`GlauxL1SyncVerifier` + thin `v0.8` core integration). Its primary advantage is **permissionless propagation**: once an account holder executes `MIGRA` or advances `revocationEpoch` once on Ethereum L1, **any third party holding zero private keys** can prove that finalized L1 storage slot on OP Stack rollups (and relay it natively on Arbitrum and ZK rollups) to permanently lock out classical curves (`secp256k1`, `P-256`) and advance PQ key roots across all L2 deployments.

To preserve `v0.6.0` (`d7dfcb46`) unmodified for audit and stay strictly within the `24,576 B` EIP-170 runtime limit (`GlauxAccount` has `1,620 B` remaining), RLP/MPT/SSZ proof verification never enters core account bytecode. All proof parsing lives in external per-chain singleton verifiers, targeting a phased post-audit `v0.8+` rollout.

---

## 1. Problem Statement: Asymmetric Multichain Exposure

### 1.1 The Multichain Synchronization Gap

A Glaux account shares one deterministic `CREATE2` address across Ethereum L1 and every EVM L2 where it is used, operating with a `2-of-3` or `2-of-4` classical everyday quorum (`secp256k1` raw / EIP-712 `kind 4`, `P-256` raw / WebAuthn) backed by an optional dormant `SLH-DSA-SHA2-128s` (FIPS 205) post-quantum reserve (`2..4` keys, `2-of-m` quorum) or a native `n = 0` PQ-only birth.

Because each chain's `STATE_SLOT` (`MODE_PQ`, `ROTATED`, `LOCK`, nonces) and `PQ_ROOT_SLOT` are isolated in local rollup storage, two severe asymmetric exposure windows arise whenever an emergency state transition occurs:

1. **Emergency `MIGRA` race (quantum capability or classical curve break)**: The account holder triggers `MIGRA` on Ethereum L1, permanently latching `MODE_PQ = 1` and disabling `secp256k1` and `P-256`. Until the holder also signs and lands `MIGRA` on Base, Optimism, Arbitrum, Unichain, Scroll, and every other L2 holding funds, those L2 clones continue accepting classical `2-of-3` / `2-of-4` signatures. An adversary observing the L1 `MIGRA` transaction in the mempool or in an L1 block can race the owner on lagging L2s and drain assets before the owner finishes fanout.
2. **Compromised-key revocation lag**: If a classical signer (or a PQ reserve leaf) is compromised and revoked on L1 via key rotation, the compromised key remains valid in the quorum of every un-updated L2 clone. If the owner lacks native gas on an infrequently used L2, experiences RPC failure, or cannot safely bring cold PQ keys online repeatedly across `N` networks, exposure persists indefinitely.

### 1.2 Comparison with Existing `planMultichainFanout`

Today, `@glaux-eth/sdk` provides `planMultichainFanout`, which constructs and broadcasts per-chain signed `UpdateBlock` / `MIGRA` transactions across `N` networks.

| Dimension | `planMultichainFanout` (`v0.6.0`, available today) | L1→L2 Native State-Proof Keystore (`v0.8+`) |
|---|---|---|
| **L1 dependency** | None (works for L2-only accounts with zero L1 gas) | Requires 1 L1 anchor write (deployed clone or counterfactual PQ cert) |
| **Holder signatures required** | `N` chain-bound authorizations (one per network) | **1** L1 authorization total across all `N` networks |
| **Who can complete L2 propagation** | Holder (or holder with pre-signed fanout bundle) | **Anyone** (permissionless watchtowers, bundlers, third parties with zero keys) |
| **L2 execution gas (OP Stack / MPT)** | `~975,456` standalone tx gas per `SLH-DSA` sig (`~1.65M+` verifier gas for `2-of-m` quorum) | `~100k–250k` gas per L2 (RLP + 2-level MPT proof) |
| **L2 calldata per chain** | `8,196 B` baseline per sig (`~16 KB` for `2-of-m` PQ quorum; EIP-7623 floor `339,990` per sig) | `~3–6 KB` proof calldata per L2 |
| **Finality latency** | Immediate upon L2 inclusion (seconds) | ~12.8 min (2 L1 epochs) for irreversible `MODE_PQ` latch; seconds for optional reversible pause |
| **Resilience to L1 fee spikes / censorship** | Unaffected by L1 congestion | Local L2 `SLH-DSA` path remains unconditionally available as fallback |

`planMultichainFanout` is not deprecated: it remains the fastest zero-L1-dependency path for routine multi-L2 operations and the emergency fallback during extreme L1 congestion. The L1→L2 keystore closes the asymmetric exposure gap by making L1 the single authoritative root of emergency revocation with permissionless L2 convergence.

---

## 2. Minimal L1 Keystore Anchor (`GlauxKeystoreAnchor`)

### 2.1 Design Principles

`GlauxKeystoreAnchor` is a single, immutable, governance-free contract deployed deterministically on Ethereum L1 via `CREATE2`. It holds **no admin keys, no pause switches, no upgradeability, and no ETH**. Its sole purpose is to maintain an authoritative, strictly monotonic emergency state commitment per Glaux account in a storage layout optimized for minimal `eth_getProof` Merkle-Patricia Trie (MPT) proofs.

### 2.2 Storage Layout: Single-Slot Proof Commitment

A naive layout storing `modePq`, `revocationEpoch`, and a full 256-bit `pqRoot` across two separate storage slots requires proving two storage MPT branches on every L2 (~`2×` storage proof calldata and gas). Conversely, truncating `pqRoot` to fit inside one 32-byte slot alongside `modePq` and `revocationEpoch` weakens collision resistance below 256 bits.

`GlauxKeystoreAnchor` avoids both compromises by storing a **256-bit commitment hash in Slot 0** of each account's record while keeping unpacked monotonic metadata in Slot 1 (and optionally `pqRoot` in Slot 2 for L1 `eth_call` visibility):

```solidity
// Canonical L1 storage layout (immutable, no proxy)
struct AnchorRecord {
    // Storage slot base + 0 (THE ONLY SLOT PROVEN ON L2):
    // commitment = keccak256(abi.encodePacked(uint8(1), modePq, revocationEpoch, pqRoot))
    bytes32 commitment;

    // Storage slot base + 1 (L1 monotonicity enforcement only; never needs L2 proof):
    // bit 0:      modePq (0 -> 1 irreversible)
    // bits 1..64: revocationEpoch (uint64, strictly non-decreasing)
    // bits 65..128: updatedAtBlock (uint64, L1 block.number)
    uint256 packedMeta;

    // Storage slot base + 2 (L1 readability & counterfactual Path B key continuity):
    bytes32 pqRoot;
}

// Mapping slot index = 0.
// Proven L2 storage key for `account`:
//   storageKey = keccak256(abi.encode(account, uint256(0)))
//   mptKey     = keccak256(abi.encodePacked(storageKey))
mapping(address => AnchorRecord) public anchors;
```

**Why this layout is optimal:**

1. **Single storage MPT proof per L2 sync**: The L2 verifier proves only `anchors[account].commitment` (mapping slot `0`, struct offset `0`). The relayer supplies `(uint8 version, bool modePq, uint64 revocationEpoch, bytes32 pqRoot)` (`42 B` of calldata), and the L2 verifier checks `keccak256(abi.encodePacked(version, modePq, revocationEpoch, pqRoot)) == provenCommitment` (~`42` gas).
2. **Full 256-bit `pqRoot` binding**: No hash truncation is required.
3. **Strict L1 monotonicity**: `packedMeta` enforces on L1 that `modePq` can never transition `1 → 0`, and that every update either strictly increases `revocationEpoch` or flips `modePq` from `0 → 1` at the current epoch.
4. **Low L1 write cost**: First anchor write touches 3 cold slots (~`66k` gas plus event); subsequent updates touch warm/non-zero slots (~`15k` gas).

### 2.3 Deterministic Binding to Counterfactual `CREATE2` Addresses

Every Glaux account address is uniquely determined by:

```text
account = address(uint160(uint256(keccak256(abi.encodePacked(
    bytes1(0xff),
    GLAUX_FACTORY,
    salt,
    EIP1167_INITCODE_HASH
)))))
```

where `salt` commits deterministically to the account's immutable `BirthSegment` (classical keys or `n = 0` PQ-only birth policy, initial `pqRoot`, and birth configuration). `GlauxKeystoreAnchor` supports **two mutually exclusive authorization paths** per account, guaranteeing deterministic binding whether or not the L1 EIP-1167 clone has ever been deployed:

```mermaid
flowchart LR
    A["Account Holder on L1"] --> B{"L1 clone deployed?<br/>(account.code.length &gt; 0)"}
    B -- "Yes (Path A)" --> C["L1 GlauxAccount<br/>executes MIGRA / rotation"]
    C --> D["Calls GlauxKeystoreAnchor<br/>msg.sender == account"]
    B -- "No (Path B)" --> E["Counterfactual call with<br/>BirthSegment + 2-of-m SLH-DSA cert"]
    E --> F["Verify CREATE2 address == account<br/>&amp; verify cert via GlauxSlhVerifier"]
    F --> G["Write AnchorRecord<br/>(commitment, packedMeta, pqRoot)"]
    D --> G
    G --> H["Emit AnchorUpdated<br/>L1 stateRoot updated"]
```

#### Path A: Deployed L1 Account (`msg.sender == account`)

- **Entrypoint**: `anchorFromAccount(bool modePq, uint64 revocationEpoch, bytes32 pqRoot)`
- **Authorization**: `msg.sender` is the L1 Glaux EIP-1167 clone itself. Because the L1 clone already verified the account's active quorum (`2-of-m` `SLH-DSA` for `MIGRA`, or active policy for rotation), `GlauxKeystoreAnchor` performs **zero signature verification**.
- **Enforcement**:
  - `if (prev.modePq && !modePq) revert ModePqIrreversible();`
  - `if (revocationEpoch < prev.revocationEpoch) revert EpochRegression();`
  - `if (revocationEpoch == prev.revocationEpoch && !(modePq && !prev.modePq)) revert NoStateAdvancement();`
  - Updates `commitment`, `packedMeta`, and `pqRoot`, and emits `AnchorUpdated(account, modePq, revocationEpoch, pqRoot, commitment)`.
- **UX**: Can be bundled as an atomic post-`MIGRA` call in the same L1 transaction, adding ~`66k` gas on top of the L1 `MIGRA` transaction.

#### Path B: Counterfactual Direct Anchoring (No L1 Clone Deployment Required)

Many users deploy and transact exclusively on L2s and have never deployed their `52 B` EIP-1167 proxy on L1. Path B allows these users to anchor `MIGRA` or key revocation directly on L1 without deploying their L1 account first:

- **Entrypoint**: `anchorCounterfactual(bytes32 salt, BirthSegment calldata birth, bool modePq, uint64 revocationEpoch, bytes32 pqRoot, PqCert calldata cert)`
- **Authorization & Invariants**:
  1. **Deterministic address derivation**: Recompute `account` from `GLAUX_FACTORY`, `EIP1167_INITCODE_HASH`, and `salt`, verifying that `salt` matches `keccak256(abi.encode(birth))` (matching Glaux's exact counterfactual birth derivation).
  2. **Deployed-account exclusivity (critical invariant)**: Require `account.code.length == 0`. The moment an account deploys its L1 clone, Path B **permanently disables** for that address and Path A becomes exclusively authoritative. Without this rule, a compromised birth PQ key could use Path B to overwrite an L1 clone whose `PQ_ROOT_SLOT` has already been rotated.
  3. **Active root continuity**:
     - If `anchors[account].commitment == bytes32(0)` (first anchor): verify the `2-of-m` `SLH-DSA-SHA2-128s` certificate against `birth.pqRoot` (reverting if `birth.pqRoot == bytes32(0)`, i.e., classical-only account with no PQ reserve).
     - If `anchors[account].commitment != bytes32(0)` (subsequent counterfactual update): verify against `anchors[account].pqRoot`, **never** against `birth.pqRoot`. This prevents replay of previously rotated-out birth PQ keys while the L1 clone remains undeployed.
  4. **Domain-separated PQ digest**: Verify `2-of-m` distinct leaves via the deployed L1 `GlauxSlhVerifier` (`2,058 B`, `0` storage, SHA-256 `0x02` precompile) over:
     ```text
     digest = keccak256(abi.encode(
         "GLAUX_L1_ANCHOR_V1",
         block.chainid,        // must be 1 on Ethereum L1
         address(this),        // GlauxKeystoreAnchor address
         account,
         modePq,
         revocationEpoch,
         pqRoot
     ))
     ```
  5. **L1 gas reality**: Verifying a `2-of-m` `SLH-DSA-SHA2-128s` quorum on L1 via `GlauxSlhVerifier` (`826,860` verifier-frame gas per signature) consumes roughly `~1.8M–2.0M` L1 gas total (including calldata and storage writes). While nontrivial during L1 congestion, this is a **one-time emergency cost** amortized across all `N` L2s via permissionless propagation and requires zero L1 proxy deployment.

---

## 3. Per-Rollup Native L1 State-Root Availability & Proof Verification Matrix

Rollups differ substantially in how—and whether—they expose Ethereum L1 block hashes or state roots inside the L2 execution environment. A credible multichain design must account for these differences honestly rather than assuming a uniform L1 state-root oracle.

### 3.1 OP Stack (Base, Optimism, Unichain, and OP Chains)

- **Native predeploys**:
  - `L1Block` (`0x4200000000000000000000000000000000000015`): Updated by the sequencer's L1 attributes deposit transaction; exposes `number()`, `timestamp()`, and `hash()` of the current L1 origin block.
  - `EIP-4788` Beacon Block Root Contract (`0x000F3df6D732807Ef1319fB7B8bB8522d0Beac02`): Ring buffer storing the last `8,191` L1 parent beacon block roots (~`27.3` hours at 12-second slots), indexed by L1 block timestamp.
- **Verification chain**:
  - **Sub-path 1 — Via `EIP-4788` Beacon Root (Recommended for finalized proofs)**:
    1. Read `beaconRoot = EIP4788.staticcall(abi.encode(l1Timestamp))` for a timestamp proven to be at least `FINALITY_SECONDS` (≥ 2 epochs / ~12.8 min) older than `L1Block.timestamp()`.
    2. Verify a compact SSZ Merkle branch (~`11–12` SHA-256 hashes via precompile `0x02`, ~`5k` gas, ~`384 B` calldata) from `beaconRoot` to `ExecutionPayloadHeader.state_root` (and `block_number` for monotonicity checks).
    3. Verify **Account MPT proof** for `keccak256(abi.encodePacked(GLAUX_KEYSTORE_ANCHOR))` against `state_root` → extract `storageRoot`.
    4. Verify **Storage MPT proof** for `keccak256(abi.encodePacked(keccak256(abi.encode(account, uint256(0)))))` against `storageRoot` → extract `commitment`.
    5. Verify `keccak256(abi.encodePacked(uint8(1), modePq, revocationEpoch, pqRoot)) == commitment`.
    - *Key engineering advantage*: Because `EIP-4788` retains `8,191` historical roots (~27.3 hours), relayer transactions **never suffer mempool freshness races** when L1 advances by one block, and can directly reference a **finalized** L1 block without requiring any stateful checkpointing contract on L2.
  - **Sub-path 2 — Via `L1Block.hash()` + RLP Execution Header (Fallback & Fast Pause)**:
    1. Submit the RLP-encoded L1 execution block header (`~550–650 B`) and verify `keccak256(rlpHeader) == L1Block.hash()` (or against a permissionless L2 ring-buffer contract that snapshots `L1Block.hash()` whenever anyone pings it).
    2. Parse `stateRoot` (field index 3) and `number` (field index 8) from the RLP header.
    3. Verify Account MPT proof → Storage MPT proof → `commitment` preimage as above.
    - *Caveat*: Querying `L1Block.hash()` directly only matches the *current* L1 origin block, making uncheckpointed transactions vulnerable to race failures when a new L1 block arrives. Furthermore, `L1Block.hash()` reflects the sequencer's current L1 origin—which is typically only a few L1 blocks behind head, **not** L1 finalized. Therefore, raw `L1Block.hash()` without finality aging is suitable only for the **reversible pause** tier (Section 4.2), unless paired with an L2 checkpoint ring buffer that waits `FINALITY_DEPTH` blocks before marking a recorded hash finalized.

### 3.2 Arbitrum One & Arbitrum Nova

- **Honest disclosure**: Arbitrum Nitro's EVM does **not** expose an arbitrary historical L1 `stateRoot` or `L1Block.hash()` predeploy analogous to OP Stack's `L1Block`. On Arbitrum, `ArbSys` (`0x0000000000000000000000000000000000000064`) handles L2 block numbers and L2→L1 withdrawals, while `block.number` returns an L1 block number estimate rather than an L1 block hash or state root. Direct trustless MPT verification against a native L1 predeploy is therefore **not available out of the box** on Arbitrum today.
- **Native L1→L2 path on Arbitrum (Available Today)**:
  - **Retryable Tickets (`IInbox.createRetryableTicket`) + L1-to-L2 Address Aliasing**: A stateless L1 relay contract (`GlauxArbitrumL1Relay`) reads `anchors[account]` directly from `GlauxKeystoreAnchor` on L1 (anyone can call it permissionlessly—even batching multiple accounts in one ticket) and submits a retryable ticket through Arbitrum's canonical `Inbox`.
  - On Arbitrum, `GlauxArbitrumSyncReceiver` verifies:
    ```solidity
    require(msg.sender == AddressAliasHelper.applyL1ToL2Alias(L1_RELAY_ADDRESS), "Not L1 relay");
    ```
    (where aliasing adds `0x1111000000000000000000000000000000001111` mod `2^160`).
  - **Trade-offs**:
    - *Pros*: Zero MPT/RLP verification gas on Arbitrum (~`30k–60k` L2 gas on receiver); 100% native Arbitrum bridge security; guaranteed censorship resistance via Arbitrum's Delayed Inbox force-inclusion (~24 h max delay).
    - *Cons*: Requires an L1 transaction to create the retryable ticket (though permissionless and batchable across many accounts, and only paid if an account actually uses Arbitrum).
- **Forward convergence (`EIP-7888`)**: Once an `EIP-7888` Crosschain Broadcaster is deployed over Arbitrum's canonical inbox (pushing finalized L1 block hashes to Arbitrum periodically, amortized across all protocols), Arbitrum can consume the exact same RLP + 2-level MPT proof verifier used on OP Stack with zero per-account L1 relay transactions.

### 3.3 ZK Rollups (Scroll, Linea, zkSync Era) & Emerging Standards

- **Scroll**: Exposes canonical L1→L2 message passing via `L1ScrollMessenger` / `L2ScrollMessenger` (`xDomainMessageSender()` check) with forced inclusion via `L1MessageQueue`. Lacks a standard arbitrary historical L1 `stateRoot` predeploy today; uses either native message relay (like Arbitrum) or an `EIP-7888` L1 blockhash broadcaster over `L1ScrollMessenger`.
- **Linea**: Exposes canonical L1→L2 messaging via `L1MessageService` (`sender()` check on L2). Same pattern: native message push today, or MPT proof verification once a canonical `EIP-7888` broadcaster relays finalized L1 roots.
- **zkSync Era**: Exposes canonical L1→L2 priority transactions via its L1 Diamond Proxy (`requestL2Transaction`, authenticated on L2 via address aliasing `L1_ADDR + 0x1111...1111`). Note that while zkSync Era's own state uses a custom Merkle tree (not Ethereum MPT), verifying an **L1** Ethereum MPT proof inside zkSync Era works identically in Solidity once an L1 `stateRoot` is bridged (with zkSync-specific ergs/gas pricing for `keccak256` and calldata).
- **Emerging Standards Alignment**:
  - **`EIP-7888` (Crosschain Broadcaster)**: Minimal standard for broadcasting L1 block hashes to L2s via each rollup's native bridge (`Broadcaster` on L1 → `Receiver` on L2). Directly solves the Arbitrum/Scroll/Linea/zkSync root-availability gap by providing a uniform `blockHash(uint256 l1BlockNumber)` interface across all rollups.
  - **`ERC-7786` (Cross-Chain Messaging Gateway)**: Standardizes `sendMessage` / `receiveMessage` across native rollup messengers, avoiding bespoke per-rollup relay ABIs for push adapters.
  - **`RIP-7755` (Cross-L2 Call / Storage Proof Standard)**: Standardizes cross-L2 storage proofs anchored through L1 state roots. Glaux Issue #58 deliberately anchors on **L1** rather than L2→L2 to avoid compounding fault-proof windows (7 days on optimistic rollups), while keeping `GlauxKeystoreAnchor`'s single-slot commitment format directly compatible with future `RIP-7755` verifiers.

### 3.4 Rollup Availability & Proof Verification Matrix

| Rollup / Family | Native L1 Root / Hash Predeploy | Verification Mechanism | Trust Model | Force-Inclusion / Censorship Resistance | Est. L2 Gas (per account) | `v0.8+` Phase |
|---|---|---|---|---|---|---|
| **OP Stack** (Base, Optimism, Unichain) | `EIP-4788` (`0x000F...ac02`, 8,191 slots) + `L1Block` (`0x4200...0015`) | SSZ (`EIP-4788`) or RLP (`L1Block`) + 2-level MPT proof | Native OP Stack L1 derivation | OP Stack L1 `OptimismPortal` deposit | `~100k–250k` gas (`~3–6 KB` calldata) | **Phase 1** |
| **Arbitrum One / Nova** | None (no L1 `stateRoot` predeploy) | Native Retryable Ticket (`Inbox` + L1 alias); later `EIP-7888` + MPT | Native Arbitrum Delayed Inbox | Arbitrum Delayed Inbox (~24 h force-include) | `~30k–60k` gas (push) / `~100k–250k` (`EIP-7888`) | **Phase 3** |
| **Scroll** | None natively | `L1ScrollMessenger` relay; later `EIP-7888` + MPT | Native Scroll L1 bridge + ZK prover | `L1MessageQueue` force-include | `~40k–70k` gas (push) / `~100k–250k` (`EIP-7888`) | **Phase 3** |
| **Linea** | None natively | `L1MessageService` relay; later `EIP-7888` + MPT | Native Linea bridge + ZK prover | Canonical L1 message service | `~40k–70k` gas (push) / `~100k–250k` (`EIP-7888`) | **Phase 3** |
| **zkSync Era** | None natively | L1 Priority Tx (`requestL2Transaction` + alias); later `EIP-7888` + MPT | Native zkSync Diamond Proxy + ZK prover | L1 Priority Queue force-include | `~50k–90k` ergs-equiv (push) | **Phase 3** |

### 3.5 Quantitative Gas Comparison & The Killer Property

Using Glaux `v0.6.0`'s verified baseline for `GlauxSlhVerifier` (`826,860` verifier-frame gas, `~975,456` standalone tx gas with `8,196 B` calldata, EIP-7623 calldata floor `339,990` gas):

| Operation per L2 | Execution Gas | Calldata Size | Keys Needed on L2 |
|---|---|---|---|
| Direct L2 `SLH-DSA-SHA2-128s` (1 sig baseline) | `~975,456` (`826,860` verifier frame) | `8,196 B` (EIP-7623 floor `339,990`) | Active PQ signing key |
| Direct L2 `MIGRA` (`2-of-m` PQ quorum) | `~1.75M–1.95M` (2× `SLH-DSA` verify) | `~16.4 KB` | 2-of-m active PQ signing keys |
| **OP Stack L1→L2 MPT Proof Sync (`v0.8+`)** | **`~100,000–250,000`** | **`~3–6 KB`** | **Zero (permissionless)** |
| **Arbitrum Retryable Relay (`v0.8+`)** | **`~30,000–60,000`** (L2 side) | **`~200 B`** | **Zero (permissionless)** |

**Gas savings (~4×–10× vs. single-sig baseline; ~8×–16× vs. `2-of-m` PQ quorum) are only the secondary benefit.**

The **killer property** of this architecture is **permissionless, key-free propagation**:

1. The account holder signs `MIGRA` (or key revocation) **once** on Ethereum L1 and immediately returns cold PQ keys to offline storage.
2. Once that single L1 transaction lands in `GlauxKeystoreAnchor`, **anyone**—an automated watchtower, a mobile companion app, a paymaster, a family guardian, or a public relayer—can fetch `eth_getProof` and execute the L2 sync transaction on Base, Optimism, Unichain, Arbitrum, and every other supported L2 **with zero private keys and zero signing authority**.
3. Even if the owner holds zero ETH on a forgotten L2 where tokens sit idle, any third party can sponsor the `~100k–250k` L2 gas to permanently disable classical curves on that chain.

---

## 4. Fail-Closed Security Invariants & Threat Model

### 4.1 Strict Monotonicity & Conflict Resolution

Every state transition in both `GlauxKeystoreAnchor` (L1) and `GlauxL1SyncVerifier` / `GlauxCold` (L2) MUST enforce strict monotonicity:

1. **Irreversible `MODE_PQ` latch**: `MODE_PQ` transitions exclusively `0 → 1`. No L1 proof, no L2 sync message, and no module call may ever transition `MODE_PQ` from `1 → 0`. On L2:
   ```text
   newModePq = localModePq || provenL1ModePq
   ```
2. **Strictly non-decreasing `revocationEpoch`**: Each L2 account tracks `syncedL1Epoch` (initialized to `0`). A finalized L1 proof is accepted only if:
   - `provenEpoch > syncedL1Epoch` (advances epoch, optionally updates `PQ_ROOT_SLOT`, and OR-latches `MODE_PQ`), **OR**
   - `provenEpoch == syncedL1Epoch && provenModePq && !localModePq` (same-epoch `MODE_PQ` latch).
   - Stale proofs with `provenEpoch < syncedL1Epoch` MUST revert unconditionally.
3. **Anti-regression against local L2 emergency rotations**: If a user rotated `PQ_ROOT_SLOT` locally on L2 (via the independent local `SLH-DSA` path during an L1 outage), a stale earlier L1 proof MUST NOT revert the L2's `PQ_ROOT_SLOT` back to an older compromised root. To enforce this cleanly:
   - Every local L2 PQ rotation increments a local `minAcceptedL1Epoch` watermark (or requires the user to declare the new epoch `> syncedL1Epoch`), OR
   - On L2, L1 proofs unconditionally enforce `MODE_PQ = 1` (purely tightening security), while overwriting `PQ_ROOT_SLOT` requires `provenEpoch > max(syncedL1Epoch, localPqEpoch)` so a newer local L2 PQ rotation is never clobbered by an older L1 root.

### 4.2 Reorg & Finality Safety: Two-Tier Head Model

Latching `MODE_PQ = 1` is **irreversible**. If an L2 verifier accepted an unfinalized L1 block root and L1 subsequently experienced a short reorg (or a faulty/malicious sequencer injected an invalid unsafe L1 origin prior to settlement), an account could be prematurely locked into PQ-only mode on one L2 while L1 never finalized the `MIGRA`.

Conversely, waiting ~`12.8` minutes (2 Ethereum Beacon Chain epochs / 64 slots) before taking *any* protective action leaves a 12.8-minute race window for an attacker holding compromised classical keys.

Glaux resolves this tension with a **Two-Tier Fail-Closed Finality Model**:

```mermaid
sequenceDiagram
    participant Owner as "Owner (L1)"
    participant Anchor as "GlauxKeystoreAnchor (L1)"
    participant Relayer as "Permissionless Relayer"
    participant L2Sync as "GlauxL1SyncVerifier + Account (L2)"

    Owner->>Anchor: "1. MIGRA / Revocation tx (t = 0s)"
    Note over Anchor: "AnchorUpdated emitted in L1 block B"

    Relayer->>L2Sync: "2. Optional Fast Pause Proof (unsafe/safe head, t ~ 15-30s)"
    L2Sync-->>L2Sync: "Verify MPT proof against recent L1Block / EIP-4788 root"
    Note over L2Sync: "Sets REVERSIBLE classical freeze (LOCK window, e.g. 45 min)<br/>Classical keys blocked; local SLH-DSA stays live"

    Note over Anchor: "L1 reaches Finality (2 epochs, ~12.8 min)"

    Relayer->>L2Sync: "3. Finalized Proof (EIP-4788 / finalized root, t ~ 13 min)"
    L2Sync-->>L2Sync: "Verify l1BlockAge >= FINALITY_DEPTH (64+ blocks / ~15 min)"
    Note over L2Sync: "Sets IRREVERSIBLE MODE_PQ = 1 & advances PQ_ROOT_SLOT"
```

1. **Tier 1 — Finalized Head (Mandatory for Irreversible State Changes)**:
   - Permanent `MODE_PQ = 1` latching and `PQ_ROOT_SLOT` replacement **MUST** verify that the proven L1 block has reached Ethereum finality:
     - Using `EIP-4788` on OP Stack: require `L1Block.timestamp() - provenL1Timestamp >= FINALITY_DELAY` (conservatively `900` seconds = `15` minutes, exceeding 2 epochs = `768` seconds with safety margin; alternatively `>= 75` L1 blocks if reading `block_number` from SSZ/RLP header, noting that missed slots make epoch/time-bounded or finality-oracle checks preferable—specifically enforcing **both** `elapsedTime >= 900s` and `elapsedBlocks >= 64` guards against both clock skew and long non-finality periods; during an Ethereum inactivity leak > 4 epochs, users still have local L2 `SLH-DSA`).
   - Note an honest subtlety about Ethereum finality during an **inactivity leak**: wall-clock elapsed time (`900s`) and `64` blocks confirm finality under normal PoS operation (>2/3 participation), but an L2 EVM cannot natively read the Beacon Chain's `finalized_checkpoint` without a Beacon light-client proof. For `v0.8`, requiring `elapsedBlocks >= 64 && elapsedTime >= 900` (with an option to verify `EIP-4788` `finalized_checkpoint` SSZ branch if stronger proof-of-finality is desired) is explicit, transparent, and strictly fail-closed because an attacker **still cannot forge an authorized L1 anchor write** without the owner's PQ or L1 account keys.
2. **Tier 2 — Unsafe/Safe Head (Optional Fast Reversible Classical Freeze)**:
   - Any permissionless relayer can prove a newly included (unfinalized) L1 `AnchorRecord` with `modePq == true` or `revocationEpoch > syncedL1Epoch` immediately (~15–30 s after L1 inclusion).
   - This does **not** set irreversible `MODE_PQ = 1`. Instead, it sets a **time-bounded reversible classical freeze** (`classicalFreezeUntil = block.timestamp + 45 minutes`, reusing or complementing the core `LOCK` semantic):
     - Classical `secp256k1` and `P-256` executions revert while `block.timestamp < classicalFreezeUntil`.
     - Local `SLH-DSA-SHA2-128s` executions remain **unconditionally live**.
     - If the L1 block finalizes normally, Tier 1 upgrades the freeze into irreversible `MODE_PQ = 1`.
     - If the L1 block reorgs and the L1 anchor reverts to `0`, the freeze automatically expires after 45 minutes (or can be cleared immediately via a finalized L1 non-inclusion proof or local PQ signature).
   - **Anti-griefing property**: Because even Tier 2 requires a valid MPT proof against a real L1 state root showing `anchors[account].commitment != 0`, a random attacker **cannot** pause an arbitrary user's classical keys without the user's own L1 authorization.

### 4.3 Liveness Under L1 Fee Spikes & Sequencer Censorship

- **L1 congestion independence**: During a quantum scare or market crash, L1 gas fees may spike by 10×–100×. Because `GlauxL1SyncVerifier` is purely additive, every L2 Glaux account retains its full, self-contained local `SLH-DSA-SHA2-128s` (`GlauxSlhVerifier`) execution path. A holder can always execute `MIGRA` or recovery directly on any L2 without touching Ethereum L1.
- **Sequencer censorship resistance**: If an L2 sequencer censors permissionless sync transactions:
  - On OP Stack, any relayer or user can force-include the sync transaction via `OptimismPortal.depositTransaction` on L1.
  - On Arbitrum, retryable tickets force-include via the Delayed Inbox after the delayed-inbox window.
  - On Scroll/zkSync, canonical L1 forced-inclusion queues guarantee delivery.
- **No fail-deadly hooks**: Any L1 sync hook must NEVER block `SLH-DSA` post-quantum execution, even if the L2's L1 root predeploy (`EIP-4788` / `L1Block`) temporarily returns zero or stalls.

### 4.4 Zero Third-Party Bridge or Multisig Trust

`GlauxL1SyncVerifier` and all relay adapters MUST rely **exclusively** on Ethereum L1 consensus and each rollup's canonical L1→L2 settlement/derivation channel. External bridge networks, multisig committees, MPC oracles, and optimistic third-party relayer quorums are explicitly out of scope and prohibited.

### 4.5 Threat Matrix

| Threat Vector | Attack Mechanism | Mitigation & Invariant |
|---|---|---|
| **Stale L1 proof replay** | Relayer submits an older finalized L1 proof after a newer rotation | `provenEpoch > syncedL1Epoch` strictly enforced; `MODE_PQ` is logical OR (`0 → 1` only) |
| **Path B takeover after L1 deploy** | Compromised birth PQ key calls `anchorCounterfactual` after L1 clone rotated `PQ_ROOT_SLOT` | `anchorCounterfactual` reverts if `account.code.length > 0`; subsequent Path B calls verify against `anchors[account].pqRoot`, never `birth.pqRoot` |
| **Malformed RLP / MPT malleability** | Crafted non-canonical RLP encodings or truncated trie nodes bypass value extraction | Strict canonical RLP length/prefix checks, exact 32-byte key nibble traversal, empty-node non-inclusion distinct from zero value, differential testing vs. `go-ethereum` |
| **L1 reorg causing false `MODE_PQ`** | Unfinalized L1 block reorgs after L2 ingests `L1Block.hash()` | Tier 1 irreversible `MODE_PQ` requires `elapsedBlocks >= 64 && elapsedTime >= 900` (or finalized checkpoint SSZ proof); unsafe head triggers only a 45-min reversible classical freeze |
| **Fake freeze griefing** | Attacker tries to spam Tier 2 classical pauses against honest accounts | Tier 2 still requires valid L1 MPT proof of an authorized `AnchorRecord` with `modePq == 1` or `revocationEpoch > syncedL1Epoch` |
| **L1 `EIP-4788` ring-buffer eviction** | Relayer submits a proof for an L1 block older than `8,191` slots (~27.3 h) | `EIP-4788` returns `0` → verifier fails closed; relayer simply generates a fresh `eth_getProof` against any recent finalized L1 block (since `GlauxKeystoreAnchor` state persists permanently on L1!) |

Notice the final row: because `GlauxKeystoreAnchor` persists the account's latest commitment **permanently** in L1 state, proofs never expire! Even 6 months after an L1 `MIGRA`, any relayer can generate a proof against *today's* finalized L1 `stateRoot` and sync a dormant L2 account.

---

## 5. Architecture Placement & EIP-170 Budget

### 5.1 Frozen `v0.6.0` (`d7dfcb46`) Bytecode Budget

The `v0.6.0` architecture is frozen for its initial security audit and operates close to the `24,576 B` EIP-170 runtime bytecode limit:

| Contract (`v0.6.0` @ `d7dfcb46`) | Deployed Runtime Size | EIP-170 Limit | Remaining Margin |
|---|---:|---:|---:|
| `GlauxAccount` | `22,956 B` | `24,576 B` | **`1,620 B`** |
| `GlauxChecks` | `21,687 B` | `24,576 B` | **`2,889 B`** |
| `GlauxCold` | `20,794 B` | `24,576 B` | **`3,782 B`** |
| `GlauxEntry` | `6,250 B` | `24,576 B` | `18,326 B` |
| `GlauxSlhVerifier` | `2,058 B` | `24,576 B` | `22,518 B` |

### 5.2 Why MPT / RLP / SSZ Verification Must Never Enter `GlauxAccount`

A hardened RLP decoder, 2-level Ethereum Merkle-Patricia Trie verifier, and `EIP-4788` SSZ branch verifier compiles to roughly **`4,500–9,000 B`** of runtime bytecode. Placing this logic inside `GlauxAccount` (`1,620 B` margin) or `GlauxChecks` (`2,889 B` margin) is physically impossible under EIP-170. Even apart from size constraints, embedding rollup-specific L1 root extraction (`EIP-4788`, `L1Block`, Arbitrum aliasing, `EIP-7888`) into the core account contract would:

1. Expand the core audit surface with complex byte-parsing logic;
2. Break Glaux's identical-bytecode model across chains; and
3. Force core account upgrades whenever rollup L1 state-root standards evolve.

### 5.3 Clean Modular Placement (`v0.8+`)

All cryptographic proof verification lives in an **external, per-chain stateless singleton (`GlauxL1SyncVerifier`)** deployed once per L2 (zero per-account bytecode overhead). Account integration follows two clear tiers, with an honest boundary between what is possible on unmodified `v0.6.0` and what requires `v0.8`:

```mermaid
flowchart TD
    subgraph L2 ["Target L2 Rollup"]
        Relayer["Permissionless Relayer<br/>(zero keys)"] --> Verifier["GlauxL1SyncVerifier (Singleton)<br/>~5-8 KB RLP/MPT/SSZ verifier<br/>+ Rollup Root Adapter"]
        Verifier --> Registry["Verified L1 Anchor Cache<br/>account =&gt; (modePq, epoch, pqRoot, finalized)"]
        subgraph Account ["User Glaux Clone (52 B EIP-1167 Proxy)"]
            Core["GlauxAccount (22,956 B)<br/>UNTOUCHED in v0.6.0"]
            Cold["GlauxCold (20,794 B; 3,782 B margin)<br/>v0.8: +~400-600 B syncFromL1()"]
            Adapter["Glaux7579Adapter (opt-in)<br/>GlauxL1SyncModule hook"]
        end
        Relayer -. "v0.8 universal sync" .-> Cold
        Cold -- "STATICCALL verify" --> Verifier
        Cold -- "Writes STATE_SLOT (MODE_PQ / LOCK)<br/>&amp; PQ_ROOT_SLOT" --> Core
        Adapter -- "Reads pause/sync status<br/>for 7579 flows" --> Registry
    end
```

#### 1. Opt-in ERC-7579 Module (`GlauxL1SyncModule` via `Glaux7579Adapter`) — Immediate Compatibility, Scoped Enforcement

- **How it works**: A `v0.6.0` account that enables the opt-in `Glaux7579Adapter` (`MODULE_SLOT` / `MODULE_HASH_SLOT`) installs `GlauxL1SyncModule` as an ERC-7579 hook. On `preCheck`, the hook queries the L2 `GlauxL1SyncVerifier` singleton registry (`isClassicalFrozenOrMigrated(account)`) and reverts classical executions routed through the 7579 adapter.
- **Honest limitation**: Because `v0.6.0` core classical entrypoints (`secp256k1` raw / EIP-712 `kind 4`, `P-256` / WebAuthn) validate directly in `GlauxAccount` and do not grant external ERC-7579 modules write access to core `STATE_SLOT` (`MODE_PQ`) or `PQ_ROOT_SLOT`, an ERC-7579 hook alone **cannot** close native core classical paths on an unmodified `v0.6.0` deployment. It protects 7579-routed sessions/executors, not direct core transactions.

#### 2. Universal Core Sync (`v0.8` Thin Delegate in `GlauxCold`, Reachable via `SEL_UPGRADE`) — Complete Enforcement

- **How it works**: In `v0.8`, `GlauxCold` (`20,794 B`, **`3,782 B` margin**) adds a minimal, opt-in permissionless entrypoint (`syncFromL1(bytes calldata proof)`) costing roughly **`~400–600 B`** of runtime bytecode—leaving `>3,100 B` of margin in `GlauxCold` and `0 B` added to `GlauxAccount`.
- **Execution flow**:
  1. Reads the account's opt-in `L1SyncConfig` (stored in a dedicated extension slot or derived from `INIT_POLICY_SLOT` / module registry, disabled by default for L2-only users who want zero L1 coupling).
  2. Performs a `STATICCALL` to the configured per-chain `GlauxL1SyncVerifier` singleton:
     `(bool finalized, bool modePq, uint64 epoch, bytes32 pqRoot) = verifier.verify(address(this), proof)`.
  3. If `finalized`: enforces monotonicity against `syncedL1Epoch`, latches `MODE_PQ = 1` in `STATE_SLOT` if `modePq`, and updates `PQ_ROOT_SLOT` if `pqRoot != bytes32(0)` and `epoch > max(syncedL1Epoch, localPqEpoch)`.
  4. If `!finalized` (Tier 2 unsafe head): sets the 45-minute reversible classical freeze in `STATE_SLOT` (`LOCK` / freeze timestamp) without mutating `MODE_PQ` or `PQ_ROOT_SLOT`.
- **Upgrade path for `v0.6.0` accounts**: Existing `v0.6.0` (`d7dfcb46`) accounts require zero redeployment and retain their exact `CREATE2` address. Once `v0.8` is audited and released, holders who want universal L1→L2 sync opt in via Glaux's existing PQ-authorized `SEL_UPGRADE` (`UPGRADED` flag in `STATE_SLOT`), pointing their clone to the audited `v0.8` implementation.

---

## 6. Phased Post-Audit Implementation Plan (`v0.8+`)

> **Release Gate**: Glaux `v0.6.0` (`d7dfcb46`) remains completely frozen through its initial security audit. No code for Issue #58 merges onto the `v0.6.0` audit branch.

### Phase 1: `GlauxKeystoreAnchor` + OP Stack Proof Verifier PoC & Foundry Differential Tests

- **Contracts**:
  - `GlauxKeystoreAnchor.sol`: Immutable L1 anchor implementing `AnchorRecord` (`commitment` in slot 0, `packedMeta` in slot 1, `pqRoot` in slot 2), Path A (`anchorFromAccount`), and Path B (`anchorCounterfactual` with `CREATE2` verification, `account.code.length == 0` guard, active-root continuity, and `GlauxSlhVerifier` integration).
  - `GlauxMptVerifier.sol` & `GlauxSszVerifier.sol`: Hardened canonical RLP decoder, 2-level Ethereum MPT verifier, and `EIP-4788` `ExecutionPayloadHeader.state_root` SSZ verifier.
  - `GlauxOpStackSyncVerifier.sol`: Singleton verifier combining `EIP-4788` (Tier 1 finalized proofs) and `L1Block.hash()` (Tier 2 optional fast pause).
  - `GlauxCold` (`v0.8` branch): Thin `syncFromL1` delegate (~`400–600 B`) + opt-in `GlauxL1SyncModule` prototype.
- **Verification & Differential Testing**:
  - Foundry fork tests against real Ethereum L1 + OP Stack RPC `eth_getProof` witnesses and beacon block SSZ proofs.
  - Differential fuzzing against `go-ethereum` / `alloy-trie` trie roots, including adversarial non-canonical RLP, truncated/duplicated trie nodes, and empty-slot non-inclusion proofs.
  - Explicit negative invariant tests: Path B reverts once L1 clone has code; `MODE_PQ` `1 → 0` reverts; `revocationEpoch` regression reverts; unfinalized proof cannot latch `MODE_PQ = 1`; local `SLH-DSA` remains live during Tier 2 freeze and `EIP-4788` failure.
  - CI bytecode gate confirming `GlauxAccount` unchanged (`22,956 B`) and `GlauxCold` comfortably under `24,576 B`.

### Phase 2: Permissionless Watchtower & Proof-Builder CLI in `@glaux-eth/sdk`

- **SDK APIs (`@glaux-eth/sdk`)**:
  - `fetchL1AnchorState(l1Rpc, account)`: Reads `GlauxKeystoreAnchor` record and determines sync delta per target L2.
  - `buildOpStackSyncProof(l1Rpc, beaconApi, account, { tier: "pause" | "finalized" })`: Fetches `eth_getProof` for `GlauxKeystoreAnchor` slot `keccak256(abi.encode(account, 0))` + `EIP-4788` SSZ witness (or RLP header for Tier 2 pause) and returns ready-to-submit calldata.
  - Unified orchestration helper combining `planMultichainFanout` (for chains without L1 sync enabled or under L1 fee spikes) with permissionless L1→L2 state-proof sync.
- **Stateless Watchtower CLI (`glaux-watchtower`)**:
  - Watches `AnchorUpdated` events on L1 for a configured list of account addresses (zero private keys for those accounts; only a hot gas-sponsor key on target L2s).
  - Immediately submits optional Tier 2 pause proofs on OP Stack L2s, waits for L1 finality (~15 min), and submits Tier 1 finalized proofs automatically.
  - Ships with self-hosting runbook (single-binary/Docker) and gas-estimation alerts.

### Phase 3: Arbitrum Retryable/Alias Adapter & `EIP-7888` / `RIP-7755` Alignment

- **Arbitrum Native Push Adapter**:
  - `GlauxArbitrumL1Relay.sol`: Permissionless, batchable L1 relay reading `GlauxKeystoreAnchor` and dispatching retryable tickets through Arbitrum's canonical `Inbox`.
  - `GlauxArbitrumSyncReceiver.sol`: Authenticates `AddressAliasHelper.applyL1ToL2Alias(L1_RELAY_ADDRESS)` and feeds verified finalized records directly to `GlauxCold.syncFromL1` (zero MPT verification gas on Arbitrum).
- **Multi-Rollup Standard Convergence**:
  - `GlauxEip7888RootProvider.sol`: Pluggable root-provider adapter consuming canonical `EIP-7888` L1 blockhash broadcasters on Arbitrum, Scroll, Linea, and zkSync Era so all rollups converge on the same `GlauxMptVerifier`.
  - Optional `ERC-7786` gateway adapter for Scroll/Linea native messengers and compatibility verification with `RIP-7755` proof formats.
- **Pre-Release Security Audit (`v0.8`)**:
  - Dedicated audit covering RLP/MPT/SSZ parsers, `GlauxKeystoreAnchor` Path B counterfactual verification, finality bounds, Arbitrum address aliasing, and `v0.6.0 → v0.8` `SEL_UPGRADE` migration invariants prior to mainnet deployment.
