# Issue #46 — Public Multi-Chain Recovery Proof (Ethereum Sepolia + Arbitrum Sepolia)

This directory contains the sanitized, independently verifiable proof bundle for [Issue #46](https://github.com/glaux-eth/glaux/issues/46), produced according to [docs/recovery-proof-runbook.md](../../recovery-proof-runbook.md).

## Run metadata

| Field | Value |
| --- | --- |
| Source revision | `cba27615` (`v0.12.0`) |
| Release manifest | `deploy/glaux-k1-testnet-candidate.json` |
| `canonical` | `false` (testnet candidate only; testnet ETH only) |
| `signer_class` | `software` (ephemeral in-memory software keys, simulated loss of `A+B`) |
| Chain pair | Ethereum Sepolia (`11155111`) -> Arbitrum Sepolia (`421614`) |
| Personal `2-of-4` CREATE2 account | `0x975309349db38e13365da1567009ad9a5bf4364c` |
| Initial commitment (`A B C D`) | `0x5117426683745ebe152bcfd6f0ef0354b6779b9a564580ef9d9355155ccf37cb` |
| Final commitment (`E F C D`) | `0x4ba7a802155eee06f32f9f8edd735700728ff0328663a02f939cef696acc24e8` |
| Reserve root (`pqRoot`) | `0x0000000000000000000000000000000000000000000000000000000000000000` |

## SHA-256 digests (`SHA256SUMS.txt`)

```text
62c51a44523cdffda4ca867ef558c7ef28878f68f1d1d650bd0eb195fb3e3dcd  proof.json
54e489d7ebecd424e533a83c53bfc47e736899c7ed43c5d2a8d75394fe568283  birth.json
```

## Observed state transitions & transactions

Both chains started funded (`0.00015 ETH` each) at the same undeployed `CREATE2` address (`eth_getCode == 0x` at parent block of first receipt).

| Chain | Step | Block | Active seats | `updateNonce` | `nonce` | Observed gas | Transaction |
| --- | --- | ---: | --- | ---: | ---: | ---: | --- |
| Eth Sepolia (`11155111`) | `birth` | `12383094` | `A B C D` | `0` | `0` | `355,301` | [`0x826c7a...79dfbb2`](https://sepolia.etherscan.io/tx/0x826c7a0e735a5e210490c168d7a8d31f1ec51f13b5e9cb82d09c6824679dfbb2) |
| Eth Sepolia (`11155111`) | `initial_spend` (`A+B`) | `12383096` | `A B C D` | `0` | `1` | `86,112` | [`0xa42d74...171b87`](https://sepolia.etherscan.io/tx/0xa42d74207a75affb7e4a901340717ce99b0ab61f17681e32c02c15fd7d171b87) |
| Eth Sepolia (`11155111`) | `replace_a` (`C+D`: `A->E`) | `12383098` | `E B C D` | `1` | `1` | `124,651` | [`0xc53242...01aed8e`](https://sepolia.etherscan.io/tx/0xc53242c6c7b471128113d2463c3cd42fc1b5d9aa9bc77cf1ce67d446501aed8e) |
| Eth Sepolia (`11155111`) | `replace_b` (`C+D`: `B->F`) | `12383100` | `E F C D` | `2` | `1` | `121,102` | [`0x20b946...bec431`](https://sepolia.etherscan.io/tx/0x20b9469f46d0c400884b97393cfdd6ef24df266b50ace202a5ffa9653dbec431) |
| Eth Sepolia (`11155111`) | `spend` (`E+F`) | `12383102` | `E F C D` | `2` | `2` | `86,124` | [`0xe5324b...569bbf`](https://sepolia.etherscan.io/tx/0xe5324b6f518cfb94ecf214e26a77ffd40d386054ad4c10004462c65f79569bbf) |
| Arb Sepolia (`421614`) | `delivery` (atomic birth + 2 updates + `E+F` spend) | `339630218` | `E F C D` | `2` | `1` | `448,249` | [`0xd3c5d8...bf954ff`](https://sepolia.arbiscan.io/tx/0xd3c5d8693042c7a54218e298e07250aecff052991dab2e80f7dcb34d2bf954ff) |

### Retired-pair negative probes

Replaying the `initial_spend` (`A+B`) calldata via `eth_call` at each chain's final receipt block reverts with `0x07cc321c` (`BadConfig()`):

- Ethereum Sepolia block `12383102`: `0x07cc321c`
- Arbitrum Sepolia block `339630218`: `0x07cc321c`

### Discovery & inspection checks

- `scripts.recovery.cli discover` with the two `C+D` slot hashes matched `0x975309349db38e13365da1567009ad9a5bf4364c` (`2` logs, `0` malformed, `deployment_pinned: true`) on Ethereum Sepolia (`12383094..12383102`) and on Arbitrum Sepolia (`339630218`) across both archive and pruned RPC endpoints.
- `scripts.recovery.cli inspect` confirmed `deployed: true`, `anchored: true`, `update_nonce: 2`, `applied_updates_count: 2`, `pending_updates_count: 0`, `curve_view_authenticated: true`, and `warnings: []` on both chains (`spend_nonce: 2` on Ethereum Sepolia, `spend_nonce: 1` on Arbitrum Sepolia).

## Independent verification

Run from the repository root with Python 3.11+ (standard library only):

```bash
MANIFEST=deploy/glaux-k1-testnet-candidate.json
(cd docs/proofs/issue-46 && shasum -a 256 -c SHA256SUMS.txt)
python3 -I -S scripts/tools/verify_recovery_proof.py \
  --bundle docs/proofs/issue-46/proof.json --manifest "$MANIFEST" --offline
python3 -I -S scripts/tools/verify_address.py --proofs all --json \
  --manifest "$MANIFEST" --allow-non-canonical docs/proofs/issue-46/birth.json
```

To verify on-chain inclusion, parent-block code/balances, receipts, `state()`, `pqRoot()`, and live negative probes against independent HTTPS archive endpoints:

```bash
python3 -I -S scripts/tools/verify_recovery_proof.py \
  --bundle docs/proofs/issue-46/proof.json --manifest "$MANIFEST" \
  --rpc-origin "$ETH_SEPOLIA_RPC_URL" --rpc-lagging "$ARB_SEPOLIA_RPC_URL"
```

## Declared limits

- **Correlated domains:** running ephemeral software signers in one environment simulates key loss and cannot prove physical isolation across hardware domains.
- **Gas and history:** a funded payer is required on each chain, and the locator, birth proofs, and ordered signed update history must be retained outside the lost device.
- **Lagging-chain race:** retired authority remains valid on a lagging chain until updates land there; atomic delivery closes the gap within one transaction, though an earlier transaction can still win a race.
- **Evidence scope:** testnet-only candidate (`canonical: false`), software signers (`signer_class: software`); RPC verification relies on the verifier's chosen archive endpoints.
