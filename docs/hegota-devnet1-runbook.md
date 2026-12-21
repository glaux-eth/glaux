# hegota-devnet-1 Day-0 runbook

This runbook covers the same-address EOA migration ([EIP-7851 and EIP-8151](eip7851-migration.md)) on `hegota-devnet-1`, chain ID `705537178`.

**`hegota-devnet-1` has not launched yet.** None of these steps has run on it, and no result below has been observed on that network. The preparation tool works offline. The steps that talk to the devnet can only run after launch. The two drafts can still change before they activate.

## Day-0 scope

Day-0 covers three things on the live devnet:

1. **EIP-7851.** `SETSELFDELEGATE` (`0xA7`) in the shell turns the account code into `0xef0101 || anchor`.
2. **EIP-8151.** The `ecRecover` precompile returns empty output for a signature from the retired key.
3. **Post-migration spend.** A relayer submits a two-key `pqSpend` from the migrated account at nonce 1.

The migration uses the **empty module triple**: module, code hash and initial policy hash all zero. [`Glaux7851Migration`](../src/modules/Glaux7851Migration.sol) accepts it, and Day-0 installs no vouch module.

**Deferred to Day-1: draft EIP-8565 (`VOUCH`, opcode `0xa5`).** `Glaux8151VouchModule` vouches through `TSTORE`/`TLOAD`, not through the write-only `0xa5` opcode. The module redesign for `0xa5` waits for the EIP-8565 spec freeze planned at ACDE #252.

## Tool

`scripts/testnet/hegota_devnet1_prep.py` uses only the Python standard library and never opens a network connection. Each run checks the CREATE2 pin of `GlauxSlhVerifier` and decodes and verifies everything it produced before writing it out. Run `--help` on any subcommand for its options.

| Subcommand | Purpose |
|---|---|
| `build` | Reserve seeds, `migrate(bytes)` calldata, post-migration `pqSpend`, EIP-7702 authorization template, preflight request |
| `check-trace` | GO or NO-GO from a saved `debug_traceCall` reply |
| `check-shell` | The live shell code against `Glaux7851Shell` for a logic contract and an anchor |
| `check-code` | Requires `0xef0101 \|\| anchor` after migration |
| `ecrecover-probe` | The `ecRecover` call for an old-key signature, and its classification |
| `pins` | Recomputes `V`'s Nick CREATE2 address and optionally checks its live code hash |

Exit code `0` means success or GO, `1` means a failed check or NO-GO, and `2` means invalid input.

`scripts/tools/gen_pq_spend.py --chain-id 705537178 --out FILE` writes the benchmark `pqSpend` rows for the devnet. A non-default chain ID requires `--out`, so `test/gas/cells/pq-spend.json` always keeps its chain `31337` rows.

## 1. Before the migration (after launch)

1. Qualify the endpoint ([add a chain](add-a-chain.md#1-qualify-the-endpoint)): `python -m scripts.testnet.qualify_network --custom-rpc URL --chain-id 705537178 --core-only`.
2. Check `V`. It must sit at `0x8E54Ce06A80620061bf0c54251F5F888b800CAf9`, deployed through the Nick factory with CREATE2. Its runtime code hash must be `0xe12f569992d5fe0c2c122e12f661ee1af45c14df882f3c4f37258f42b4207039`. Pass the `eth_getCode` result of `V` to `pins --v-code HEX`.
3. Deploy the anchor clone, `Glaux7851Migration` and `Glaux7851Shell` as described in [Deployment](eip7851-migration.md#deployment). Pass the shell's `eth_getCode` result to `check-shell --logic MIGRATION --anchor ANCHOR --code HEX`.
4. Fund the EOA for one transaction of about 4.2 million gas. The local two-key measurement was 4,112,212 gas. Read its nonce with `eth_getTransactionCount`.
5. For the EIP-8151 probe, sign a fresh 32-byte hash with the EOA key as a raw signature (`r || s || v`, no message prefix). Run `ecrecover-probe --hash H --signature SIG`, send the printed `eth_call`, and confirm the result is the account address.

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
- `--seed-file` reuses seeds generated earlier. The tool refuses the fixed seeds of `test/modules/eip7851/vectors.py` and `scripts/tools/gen_pq_spend.py`, any seed made of a single repeated byte, and duplicate seeds.
- The bundle holds only public data. With two keys, the birth segment is 16,027 bytes, the canary 15,920 bytes and the payload 31,950 bytes.

## 3. Preflight (required)

Never send the Type-4 migration transaction before this step returns GO.

On a node where `0xA7` is not live, the migration halts at the last instruction of the shell. The transaction burns its whole gas limit, and the EIP-7702 authorization stays applied, so the account is left as `0xef0100 || shell` ([operational limits](eip7851-migration.md#threat-model-and-operational-limits)).

1. Send the request in `preflight.json` to the devnet node. It is a `debug_traceCall` with the call tracer, and its `stateOverrides` sets the account code to `0xef0100 || shell` for that call only. The node must expose the `debug` namespace and accept `stateOverrides` in the trace configuration.
2. Save the complete JSON-RPC reply as `trace.json`.
3. Run `python -m scripts.testnet.hegota_devnet1_prep check-trace --bundle day0-bundle.json --trace trace.json`.

GO requires all of these:

- the top frame is a self-call from the account with exactly the bundle calldata, and it finished without error;
- the migration logic, reached by `DELEGATECALL`, returned `keccak256("glaux.eip7851.migrate.ok.v1")`.

The shell only reaches `0xA7` after the magic word, so a clean top frame means the opcode executed. Any error on the top frame is NO-GO, including `invalid opcode` for `0xA7`, a revert or a chain ID mismatch in the canary. Do not send on NO-GO.

## 4. Send the migration

Send one EIP-7702 (Type-4) transaction that the EOA sponsors itself. Copy the fields from `type4` in the bundle:

- `from` and `to` are the account, and `data` is `migrate(payload)`;
- the transaction nonce is the current account nonce `N`;
- the single authorization is `{chainId: 705537178, address: SHELL, nonce: N + 1}`.

The authorization nonce is `N + 1` because the sender's nonce increments before the authorization list is processed. Check the nonce again right before signing. If it has changed, rebuild with the new `--account-nonce` and reuse the same seed file. Sign with your own wallet tooling. The tool never handles the ECDSA key.

## 5. Verify on the devnet

1. **EIP-7851.** Pass the account's `eth_getCode` result to `check-code --anchor ANCHOR --code HEX`. It must exit `0`, with kind `eip7851` and the anchor as delegate.
2. **EIP-8151.** Repeat the `eth_call` from step 5 of the first section with the same signature. Pass its result to `ecrecover-probe --hash H --signature SIG --account EOA --result HEX`. The result must be empty (`eip8151Restricted: true`).
3. **Post-migration `pqSpend`.** A relayer sends `postMigration.pqSpend.calldata` to the account, because the account can no longer originate transactions. The recipient must receive `--value-wei`, and the spend nonce moves from 1 to 2.

Record the results only after observing them on the devnet. This runbook claims none of them.

## Failure handling

- **NO-GO on preflight.** Stop. Report the reasons from `check-trace` and the client version.
- **The migration transaction failed anyway.** The account carries `0xef0100 || shell`. The shell is inert, the old key still controls the account and can delegate elsewhere, and the gas is lost.
- **Wrong chain ID.** The canary signature fails and the transaction reverts. Rebuild with the right `--chain-id`.
- **Lost reserve seeds after migration.** The account is lost on this chain. No ECDSA fallback exists.

## Related documentation

- [Same-address EOA migration](eip7851-migration.md)
- [Add an EVM chain](add-a-chain.md)
- [Multi-chain operation](multichain.md)
