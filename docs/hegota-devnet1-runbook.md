# hegota-devnet-1 Day-0 runbook

This runbook covers the same-address EOA migration ([EIP-7851 and EIP-8151](eip7851-migration.md)) on `hegota-devnet-1`, chain ID `705537178`.

**Pre-launch snapshot.** As of the [19 December devnet brief](https://pq.ethereum.org/briefs/hegota-devnet-1/), `hegota-devnet-1` had yet to launch. No devnet results are claimed here. The preparation tool works offline. Confirm launch, chain ID and client support before running any network steps. Use disposable test accounts and devnet funds only.

## Day-0 scope

Day-0 covers three things on the live devnet:

1. **EIP-7851.** `SETSELFDELEGATE` (`0xA7`) in the shell turns the account code into `0xef0101 || anchor`.
2. **EIP-8151.** The `ecRecover` precompile returns empty output for a signature from the retired key.
3. **Post-migration spend.** A relayer submits a two-key `pqSpend` from the migrated account at nonce 1.

The migration uses the **empty module triple**: module, code hash and initial policy hash all zero. [`Glaux7851Migration`](../src/modules/Glaux7851Migration.sol) accepts it, and Day-0 installs no vouch module.

**Day-1 work.** [Draft EIP-8565](https://eips.ethereum.org/EIPS/eip-8565) uses the write-only `VOUCH` opcode (`0xa5`). The existing `Glaux8151VouchModule` uses `TSTORE`/`TLOAD`, which cannot write vouch storage. The module redesign waits for the specification freeze [targeted for ACDE #252](https://pq.ethereum.org/briefs/acde251/).

## Tool

`scripts/testnet/hegota_devnet1_prep.py` uses only the Python standard library and never opens a network connection. The `build` command checks the CREATE2 pin of `GlauxSlhVerifier` and verifies the signed payloads before writing the bundle. Run `--help` on any subcommand for its options.

| Subcommand | Purpose |
|---|---|
| `build` | Reserve seeds, `migrate(bytes)` calldata, post-migration `pqSpend`, EIP-7702 authorization template, preflight request |
| `check-trace` | GO or NO-GO from a saved `debug_traceCall` reply |
| `check-shell` | The live shell code against `Glaux7851Shell` for a logic contract and an anchor |
| `check-code` | Requires `0xef0101 \|\| anchor` after migration |
| `ecrecover-probe` | The `ecRecover` call for an old-key signature, and its classification |
| `pins` | Recomputes `V`'s Nick CREATE2 address and optionally checks its live code hash |

Exit code `0` means success or GO, `1` means a failed check or NO-GO, and `2` means invalid input.

For benchmarks only, run `python -m scripts.tools.gen_pq_spend --chain-id 705537178 --out FILE` with the repository dependencies and an OpenSSL build supporting SLH-DSA. A non-default chain ID requires a separate output file. The benchmark uses public test seeds. Never use those keys for migration.

## 1. Before the migration (after launch)

1. Qualify the endpoint ([add a chain](add-a-chain.md#1-qualify-the-endpoint)): `python -m scripts.testnet.qualify_network --custom-rpc URL --chain-id 705537178 --core-only`.
2. Check `V`. It must sit at `0x8E54Ce06A80620061bf0c54251F5F888b800CAf9`, deployed through the Nick factory with CREATE2. Its runtime code hash must be `0xe12f569992d5fe0c2c122e12f661ee1af45c14df882f3c4f37258f42b4207039`. Pass the `eth_getCode` result of `V` to `pins --v-code HEX`.
3. Follow [Deployment](eip7851-migration.md#deployment) for the anchor clone, `Glaux8151VouchModule`, `Glaux7851Migration` and `Glaux7851Shell`. The migration constructor requires a deployed, pinned vouch module even though the Day-0 birth leaves the account's module slot empty. Pass the shell's `eth_getCode` result to `check-shell --logic MIGRATION --anchor ANCHOR --code HEX`.
4. Fund the EOA for the migration gas limit at the chosen fee cap **plus** the post-migration transfer. The local two-key measurement of 4,112,212 gas only estimates one configuration. Read the EOA nonce with `eth_getTransactionCount`.
5. For the EIP-8151 probe, sign a fresh, locally generated 32-byte hash with the EOA key as a raw signature (`r || s || v`, no message prefix). Run `ecrecover-probe --hash H --signature SIG --account EOA`, send the printed `eth_call`, and confirm the result is the account address left-padded to 32 bytes. Stop if this control fails. Save the exact request for the post-migration check.

## 2. Build the Day-0 bundle (offline)

```sh
python -m scripts.testnet.hegota_devnet1_prep build \
  --account EOA --shell SHELL --anchor ANCHOR \
  --recipient RECIPIENT --value-wei 1000000000000000 \
  --account-nonce N --seed-out reserve-seeds.json \
  --out day0-bundle.json --preflight-json preflight.json
```

- `--chain-id` defaults to `705537178`. The canary and the post-migration `pqSpend` sign it, so the bundle works on no other chain.
- `--seed-out` creates a new file with mode `0600` holding fresh SLH-DSA-SHA2-128s seeds, two by default and up to four with `--keys`. After migration these seeds are the only authority over the account. Back them up offline before continuing. The tool never overwrites an existing seed file.
- `--seed-file` reuses a regular seed file with mode `0600` on POSIX. The tool refuses the fixed seeds of `test/modules/eip7851/vectors.py` and `scripts/tools/gen_pq_spend.py`, repeated-byte seeds, duplicates and reuse of private seed components in public keys.
- Keep seeds offline and outside the checkout. Use distinct new paths for `--out` and `--preflight-json` on every build. The bundle contains no private keys, but anyone with it can relay the signed transfer once the account migrates. Check the recipient, amount and expiry before signing.
- With two keys, the birth segment is 16,027 bytes, the canary 15,920 bytes and the payload 31,950 bytes.

## 3. Preflight (required)

Never send the Type-4 migration transaction before this step returns GO.

On a node where `0xA7` is not live, the migration halts at the last instruction of the shell. The transaction burns its whole gas limit, and the EIP-7702 authorization stays applied, so the account is left as `0xef0100 || shell` ([operational limits](eip7851-migration.md#threat-model-and-operational-limits)).

1. Send the request in `preflight.json` to the devnet node. It is a `debug_traceCall` with the call tracer, and its `stateOverrides` sets the account code to `0xef0100 || shell` for that call only. The node must expose the `debug` namespace and accept `stateOverrides` in the trace configuration.
2. Save the complete JSON-RPC reply as `trace.json`.
3. Run `python -m scripts.testnet.hegota_devnet1_prep check-trace --bundle day0-bundle.json --trace trace.json`.

The tool rechecks the signatures and matches the Type-4 template and preflight to the signed payloads. GO requires a successful self-call with empty return data and exactly one direct `DELEGATECALL` returning `keccak256("glaux.eip7851.migrate.ok.v1")`. Both inputs must match the migration calldata exactly. An invalid opcode, a revert at any depth or a malformed call tree blocks GO.

The verified 127-byte shell ends in `0xA7` after the magic check. A call trace alone cannot authenticate the node, identify the state override it applied or prove the final code change. Use a trusted endpoint, compare the direct delegate target with the migration address checked in step 3 above, and check the account code after inclusion. Stop on any mismatch or nonzero exit.

## 4. Send the migration

Send one EIP-7702 (Type-4) transaction that the EOA sponsors itself. Copy the fields from `type4` in the bundle:

- `from` and `to` are the account, and `data` is `migrate(payload)`;
- the transaction nonce is the current account nonce `N`;
- the single authorization is `{chainId: 705537178, address: SHELL, nonce: N + 1}`.

The sender's nonce increments before [EIP-7702 authorization processing](https://eips.ethereum.org/EIPS/eip-7702), so `N + 1` must be below `2**64 - 1`. Check the nonce again right before signing. If it changed or the template has null nonces, rebuild with the current `--account-nonce`, reuse the same seed file and repeat preflight. Sign with your own wallet tooling. The tool never handles the ECDSA key.

## 5. Verify on the devnet

1. **EIP-7851.** Pass the account's `eth_getCode` result to `check-code --anchor ANCHOR --code HEX`. It must exit `0`, with kind `eip7851` and the anchor as delegate.
2. **EIP-8151.** Repeat the `eth_call` from step 5 of the first section with the same signature. Pass its result to `ecrecover-probe --hash H --signature SIG --account EOA --result HEX`. The result must be empty (`eip8151Restricted: true`).
3. **Post-migration `pqSpend`.** A relayer sends `postMigration.pqSpend.calldata` to the account, because the account can no longer originate transactions. The recipient must receive `--value-wei`, and the spend nonce moves from 1 to 2.

Record the results only after observing them on the devnet. This runbook claims none of them.

## Optional live runner

`scripts/testnet/hegota_devnet1_runner.py` sends the RPC requests of this runbook and applies the checks of the preparation tool to the replies. It uses read-only methods, takes no private key or seed, and never signs or broadcasts. The offline workflow above remains complete without it. Its tests run against a simulated node. No devnet results are claimed here.

Install the packages in `scripts/requirements.txt`. The endpoint must be `https://` unless `--allow-insecure-rpc` is given. The runner redacts the endpoint and echoed credentials in its reports and saved traces. Use a trusted endpoint and keep credentials out of filenames. Command arguments may appear in shell history and process listings. Exit codes match the preparation tool.

**`probe-live`** covers steps 2 and 3 of the first section. It checks the chain ID, the client version, the head block, the code hashes of the Nick factory and of `V`, and the shell runtime when all three addresses are given. It also requires a successful `debug_traceCall` to the override address with empty input, no child calls and the expected 32-byte result. A report that lists `shell_runtime` under `skipped` still requires a separate shell check before migration.

```sh
python -m scripts.testnet.hegota_devnet1_runner probe-live --rpc-url URL \
  --logic MIGRATION --anchor ANCHOR --shell SHELL --out probe.json
```

**`run-preflight`** covers the preflight section. It verifies the bundle again, requires `preflight.json` to equal the request in the bundle and checks the chain ID before sending the trace request. GO requires both the original reply and the saved trace to pass the preparation tool's `check-trace`. If redaction would hide a failure, the runner refuses to save that trace. Check `trace.sha256` against the saved bytes and compare `delegateTarget` with the migration address before signing.

Use fresh paths for `--trace-out` and the optional `--out` report. The runner refuses existing files unless you pass `--overwrite`. That flag still protects both inputs, their aliases and reserve seed files. Use a local filesystem that supports hard links.

```sh
python -m scripts.testnet.hegota_devnet1_runner run-preflight --rpc-url URL \
  --bundle day0-bundle.json --preflight-json preflight.json --trace-out trace.json
```

**`capture-proof`** covers the verification section, after both transactions are mined.

```sh
python -m scripts.testnet.hegota_devnet1_runner capture-proof --rpc-url URL \
  --bundle day0-bundle.json --migrate-tx HASH --spend-tx HASH \
  --ecrecover-hash H --ecrecover-sig SIG --out-dir docs/proofs/hegota-devnet1
```

The runner checks all of the following before publishing the proof.

- Both receipts have status `0x1` and nonzero gas. Each transaction matches its receipt on hash, sender, destination, block and transaction index. Both transactions specify the bundle's chain ID and carry the exact calldata to the account.
- The account sent the Type-4 migration at the bundle's nonce `N`. The single [EIP-7702 authorization](https://eips.ethereum.org/EIPS/eip-7702#behavior) names the shell and the bundle's chain ID at nonce `N + 1`. Its signature must recover to the account offline. Build with `--account-nonce` and use a node that returns `yParity`, `r` and `s` for the authorization.
- A different sender relayed the `pqSpend` in a later block or at a strictly higher transaction index in the same block. Equal block numbers must have equal block hashes.
- The account code is `0xef0101 || anchor` at the head and at the migration block. If the node explicitly reports pruned historical state, the proof records `atMigrationBlock: unavailable` and relies on the head alone. Other RPC failures block the proof.
- `ecRecover` returns empty output for a signature that recovers to the account offline, and still answers for the same signature with the other parity. The second call rules out a node that returns empty output for everything.

On a pass it writes `receipts.json` and `SUMMARY.md` to a directory that holds neither file. Failed checks exit `1` without publishing a proof. Invalid inputs and output failures exit `2`. Accept the pair only after exit `0`. Confirm the recipient's balance separately.

## Failure handling

- **NO-GO on preflight.** Stop. Report the reasons from `check-trace` and the client version.
- **The migration transaction failed anyway.** Read the receipt and account code. A processed authorization survives an execution revert and can leave `0xef0100 || shell` in place. The old key can still delegate elsewhere in that state. A skipped authorization can leave the prior code unchanged even with a successful receipt.
- **Wrong chain ID.** The canary signature fails and the transaction reverts. Rebuild with the right `--chain-id`.
- **Lost reserve seeds after migration.** The account is lost on this chain. No ECDSA fallback exists.

## Related documentation

- [Same-address EOA migration](eip7851-migration.md)
- [Add an EVM chain](add-a-chain.md)
- [Multi-chain operation](multichain.md)
