# Add an EVM chain

Run these commands from the repository root with the pinned Python dependencies and Foundry installed. Set `RPC_URL` to the target endpoint and `CHAIN_ID` to its decimal chain ID. Use the same reviewed [deployment manifest](../deploy/glaux-k1-testnet-candidate.json) throughout. The checked-in candidate has `canonical: false`.

The candidate is already live on Ethereum Sepolia (11155111), Arbitrum Sepolia (421614), Base Sepolia (84532), and OP Sepolia (11155420). Find the shared CREATE2 addresses and transaction hashes in [Live Tier 1 Testnets](multichain.md#live-tier-1-testnets-v060-pre-canonical-candidate-canonical-false).

## 1. Qualify the endpoint

```bash
python3 -m scripts.testnet.qualify_network --custom-rpc "$RPC_URL" \
  --chain-id "$CHAIN_ID" --core-only
```

Omit `--chain-id` to detect it or supply `--custom-name` to label the report. Choose `--fee-oracle op` for OP Stack, `arb` for Arbitrum, or `none` (the default) when no supported oracle applies. The built-in Sepolia routes, including `op-sepolia`, are available through `--networks`.

| Tier | `p256_mode` | Qualification |
| --- | --- | --- |
| Tier 1 | `precompile_0x100` | `0x100` accepts the valid P-256 probe and rejects the invalid probe. |
| Tier 2 | `software_fallback` | Both probes return `0x`. Use `--core-only` or `--allow-software-p256` to accept the software verifier with a warning. Test P-256 and passkey flows on that path. |
| Blocked | `non_conforming` | `0x100` returns unexpected data or accepts the invalid probe. Every mode fails. |

Use `--strict-p256` to require native P-256 at `0x100`. It overrides the software fallback allowed by `--core-only` and `--allow-software-p256`, even when both are set.

`--core-only` reports the EntryPoint v0.7, Safe v1.4.1 singleton and proxy factory, and fee oracle results without requiring them to pass. All modes require these read-only core checks.

- `evm_opcodes` runs `PUSH0` and a zero-length `MCOPY` in a creation `eth_call` and requires exactly one 32-byte word equal to 1.
- `sha256_precompile` calls `0x02` with empty input (`0x`) and requires the exact SHA-256 digest of the empty byte string.
- `block_gas_limit` requires at least 6,000,000 gas. When the call probe detects repricing, the qualifier estimates the gas to create a contract with a runtime the size of `GlauxAccount` and adds any increase over the reference cost to the floor. An unavailable estimate fails the check when repricing is detected. A passing block limit below 16,777,216 triggers a warning about full post-quantum recovery. Actual deployments can still be subject to a separate per-transaction gas cap.

**Hard exclusions.** The chain must implement Ethereum CREATE2 address derivation and support the manifest's EVM bytecode, including Cancun `MCOPY`. Deployments using native EraVM CREATE2 on zkSync Era or other ZK Stack chains are outside this workflow. The NICK factory at `0x4e59b44847b379578588920cA78FbF26c0B4956C` must already have the pinned runtime. Check opcode support before broadcasting. [CREATE2](https://eips.ethereum.org/EIPS/eip-1014) · [MCOPY](https://eips.ethereum.org/EIPS/eip-5656) · [EraVM address derivation](https://docs.zksync.io/zksync-protocol/era-vm/differences/evm-instructions)

## 2. Plan and deploy the DAG

```bash
python3 -m scripts.testnet.deploy_dag --manifest deploy/glaux-k1-testnet-candidate.json \
  --rpc "$RPC_URL" --chain-id "$CHAIN_ID" --dry-run
```

Review the plan, then replace `--dry-run` with `--broadcast --account "$DEPLOYER_ACCOUNT" --record-out "deploy/chains/$CHAIN_ID.json"`. `DEPLOYER_ACCOUNT` is the name of a funded Foundry keystore account. Use `--ledger` or `--trezor` in place of `--account` to sign with a hardware wallet. For local `http://` endpoints, pass `--allow-insecure-rpc` to each command.

Broadcast requires `--chain-id` and verifies it against the endpoint before signing. It refuses non-canonical manifests on known mainnets.

The planner skips nodes with matching code, including previously deployed `F` and `V`, and aborts on any mismatch. `--cast-script FILE` exports the planned Cast commands for inspection. During broadcast, the CLI prints each hash returned in a receipt to stderr and checks the runtime code. If a later step fails, the CLI prints a `deploy_dag: recovery` JSON summary to stderr and leaves the record path untouched. It writes the chain record only after all runtime checks pass. The record lists transaction hashes for the nodes deployed during that run.

## 3. Verify the deployed core

Validate the chain record offline, then set `ADDRESS` to a role's address and compare its live runtime code hash with `verified_codehashes`.

```bash
python3 -m scripts.testnet.deploy_dag --manifest deploy/glaux-k1-testnet-candidate.json --chain-id "$CHAIN_ID" --validate-record "deploy/chains/$CHAIN_ID.json"
cast code "$ADDRESS" --rpc-url "$RPC_URL" | cast keccak
```

Run the core checks on the live endpoint.

```bash
python3 -m scripts.testnet.qualify_network --custom-rpc "$RPC_URL" \
  --chain-id "$CHAIN_ID" --core-only --manifest deploy/glaux-k1-testnet-candidate.json
```

Confirm that the report qualifies the chain, all six DAG nodes are `deployed`, and `account_init_hash` passes. Save the report with `--json-out`. For release qualification, also complete the [per-network tests](multichain.md#requirements-to-qualify-a-network).
