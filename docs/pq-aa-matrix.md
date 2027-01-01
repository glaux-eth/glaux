# PQ-AA compatibility matrix

Read-only ERC-4337 v0.7 bundler and deployless ERC-6492 probes ran against the
[`v0.6.0` candidate deployments](multichain.md#live-tier-1-testnets-v060-pre-canonical-candidate-canonical-false)
across all four Sepolia testnets on **2026-12-21** (`docs/proofs/issue-47/`,
evidence SHA-256 `0e1720df336daeccd0d29a33fe74df325dac720d31fc89f20871a291321719e3`).

**ERC-4337 gas limit met on 3/4 networks.** Base, Arbitrum and OP Sepolia
returned verification gas estimates below 500,000. On [Ethereum Sepolia](proofs/issue-47/live-v060-11155111.json),
Pimlico estimated `714,172 > 500,000` for raw P-256. Candide returned `AA13`
without an estimate. **Deployless ERC-6492 passed on 4/4 networks.**
The earlier `2026-12-14` `v0.4.0` baseline remains below for historical comparison.
No network is qualified for canonical deployment yet.

The read-only probes broadcast no transactions or UserOperations.
Funded testnet submission (`eth_sendUserOperation`), mempool
admission, on-chain inclusion and all mainnet runs remain `pending-live-run`.

[Study scope (#47)](https://github.com/glaux-eth/glaux/issues/47) ·
[Issue #4](https://github.com/glaux-eth/glaux/issues/4) ·
[Issue #44](https://github.com/glaux-eth/glaux/issues/44) ·
[2026-12-21 `v0.6.0` bundle](proofs/issue-47/live-v060-matrix.md)

## Live frozen `v0.6.0` measurements across four Sepolia testnets (2026-12-21)

All four networks share identical frozen `v0.6.0` `CREATE2` addresses
(`GlauxEntry = 0x1338667649bBfb818ee6d9F938CF34C3f722b79f`,
`GlauxAccount = 0x91cc8B13A3860F6b35DDb2E6860825E833b0dC06`,
`P256Verifier = 0xA8Aa7d6525aB427D1A4a51cE2a4b2ad7D97d6EF3`,
`GlauxSlhVerifier = 0x8E54Ce06A80620061bf0c54251F5F888b800CAf9`).
Each signed counterfactual `2-of-3` birth UserOperation (`m = 0`) uses ephemeral
test keys (`secp256k1_raw` 1,376 B, `p256_precompile_0x100` 1,600 B,
`p256_webauthn` 2,048 B — all below `MAX_USEROP_SIZE = 8,192 B`).

### ERC-4337 v0.7 bundler estimates (`v0.6.0` birth)

The [Issue #47 bundle](proofs/issue-47/live-v060-matrix.md) records the raw
P-256 result for each provider. It does not identify which P-256 backend ran.
The other two columns show the additional birth profiles from the original
study. Each gas figure is a returned `verificationGasLimit`.

| Sepolia network | Chain ID | Bundler | `secp256k1` | Raw P-256 | WebAuthn P-256 | `LIM-060` (`< 500,000`) |
| --- | ---: | --- | ---: | ---: | ---: | --- |
| Base | `84532` | Pimlico | 377,991 | 417,542 | 466,981 | PASS (3/3) |
| Base | `84532` | Candide | 499,999 | 499,999 | 499,999 | PASS (3/3) |
| Arbitrum | `421614` | Pimlico | 377,991 | 417,542 | 466,981 | PASS (3/3) |
| Arbitrum | `421614` | Candide | 499,999 | 499,999 | 499,999 | PASS (3/3) |
| OP | `11155420` | Pimlico | 377,991 | 417,542 | 466,981 | PASS (3/3) |
| OP | `11155420` | Candide | 499,999 | 499,999 | 499,999 | PASS (3/3) |
| Ethereum | `11155111` | Pimlico | 674,623 | 714,172 | 763,612 | Exceeds (3/3) |
| Ethereum | `11155111` | Candide | `AA26` | `AA13` | `AA13` | Errors only, no estimates |

> **Candide estimate caveat.** Candide returned `verificationGasLimit = 499,999` for all three profiles on all three L2 networks. The raw P-256 JSON records for those networks also show identical `callGasLimit = 200,000` and `preVerificationGas = 100,000`. These uniform values are consistent with a static ceiling or default rather than a per-profile gas measurement. Candide’s `PASS` cells confirm only the `< 500,000` threshold and do not measure actual execution gas.

Pimlico’s raw P-256 estimate fell by `29,664` gas on Base and Arbitrum
relative to the `v0.4.0` baseline. OP Sepolia had no earlier measurement.

### Deployless ERC-6492 counterfactual P-256 verification (`v0.6.0`)

`scripts/testnet/probe_bundler_erc6492.py` returned **`valid` (`0x01`) on all four
Sepolia testnets** (`11155111`, `421614`, `84532`, `11155420`) for a wrapped
counterfactual `2-of-3` raw P-256 signature verified through live `GlauxEntry`
without deploying on-chain state. Third-party deployed universal verifiers remain
`untested`.

### Separate quorum benchmark

The [`pq-stark-prover v0.5.1` blinded quorum benchmark](post-quantum.md#blinded-quorum-benchmark)
models a standalone transaction. The capacity-16 fixture breaks even at
`t* = 5` signers and costs up to `4,915,856` gas (`29.3%` of the EIP-7825 cap)
with all calldata priced as nonzero and no refund. The latest companion release is [`pq-stark-prover v2.0.0`](https://github.com/glaux-eth/pq-stark-prover/releases/tag/v2.0.0) (five active schemes after retiring `Calendar-SHRINCS`, standalone `no_std` EIP-8288 draft adapter, 23-row offline benchmark, and parallelized prover speedups).
Release `v0.7.0` keeps `ZeroDkgQuorumController` on the cubic `v0.5.1` program ID while adding the production-key `Fp4Compact128` verifier (execute wire `<= 128,225 B`, `16,165,848` direct EIP-7623 tx gas) and the two-contract single-statement L2 verifier (`8.35M`–`8.38M` direct EIP-7623 tx gas, wire above Geth's 128 KiB pool limit). Release `v0.8.0` adds the Single-Statement L2 ERC-8569 and Safe 1.5.0 adapters (`8.45M`–`8.48M` / `9.38M`–`9.42M` EIP-7623 tx gas), streaming Merkle commitments in `quorum-zk`, and the Merge Tree L2 Solidity verifier (`12.01M` direct EIP-7623 tx gas). Release `v0.9.0` completes six-scheme coverage with L0 STARK AIRs and STARK L2 Solidity verifiers. Each of the five new C16 STARK L2 fixtures (`leanSPHINCS-160`, `Falcon-512`, `ML-DSA-65`, experimental `Calendar-SHRINCS`, and stateful `leanXMSS`) reports transaction gas below Osaka's `16.78M` cap and a proof size above Geth's default `128 KiB` pool limit. The release adds four direct Solidity verifier suites and ERC-8569 adapters, hardened `MergeTreeL2Verifier` checks, and six-scheme comparison and testnet matrix tooling. Releases `v1.0.0` through `v1.2.0` add `Fp4Compact128 V2` and reduce its quorum verification cost. In `v1.2.0`, its direct, ERC-8569 and standalone ERC-1271 routes fit within Osaka's `16,777,216` gas limit at C64 and C128, while a full Safe 1.5.0 `execTransaction` still requires a gas limit above `16,777,216` under EIP-150 forwarding even though gas used drops below the cap. [`Fp4` route gas](post-quantum.md#blinded-quorum-benchmark). The [Issue #47 results](proofs/issue-47/live-v060-matrix.md) contain no
quorum UserOperations. ERC-4337 admission for this profile remains unverified.

## Historical Sepolia measurements (`v0.4.0`, 2026-12-14)

All three networks used the same `v0.4.0` addresses. The runtime bytecode of
`F` and `V` remains byte-identical through `v0.15.0`. The birth simulations
cover the deployed `v0.4.0` account and entry contracts only.

| Role | Contract | Deployed address |
| --- | --- | --- |
| `F` | `P256Verifier` | `0xA8Aa7d6525aB427D1A4a51cE2a4b2ad7D97d6EF3` |
| `V` | `GlauxSlhVerifier` | `0x8E54Ce06A80620061bf0c54251F5F888b800CAf9` |
| `I` | `GlauxAccount` | `0x196FEA1AB1653a28e51f38Ce4cC0d2EAbC3b9689` |
| `Entry` | `GlauxEntry` | `0x54FF4E4c6AB4556A9dC7525948299c2E2BaD40f6` |

### Verifier calls

On each network, `eth_call` returned `true` (`1`) for `V.verifyPure` and `1`
for both the native P-256 precompile at `0x100` and the software fallback
`F`. The SLH probe used positive vector `pos/k0/d0/det` from
`test/vectors/slh-diff/positive.json` with 8,196 B of ABI-encoded calldata.
The deployed `V` runtime is 2,058 B. Ethereum Sepolia exposed the native
P-256 precompile under EIP-7951.

The last three columns report `eth_estimateGas` in gas units. All three
Arbitrum Sepolia estimates include the L1 data gas component.

| Sepolia network | Chain ID | Block | `gasPrice` (gwei) | SLH (`V`) | Native P-256 (`0x100`) | Fallback (`F`) |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Ethereum | `11155111` | 12,335,192 | 0.001053 | 958,798 | 25,581 | 364,049 |
| Base | `84532` | 71,602,220 | 0.006000 | 964,845 | 30,811 | 370,096 |
| Arbitrum | `421614` | 337,605,061 | 0.020030 | 1,278,082 | 42,381 | 381,735 |

### Commercial ERC-4337 bundler simulations

Pimlico Alto (`public.pimlico.io/v2/<chainId>/rpc`) and Candide Voltaire
(`api.candide.dev/public/v3/<net>`) both advertised EntryPoint `v0.6`, `v0.7`,
`v0.8` and `v0.9` (`0x433709009B8330FDa32311DF1C2AFA402eD8D009`) on all three
networks. The `eth_estimateUserOperationGas` probes used EntryPoint `v0.7`
at `0x0000000071727De22E5E9d8BAf0edAc6f37da032`.

Each signed counterfactual `2-of-3` birth UserOperation (`m = 0`) carried
three possession proofs and two UserOp signatures. A read-only state override
set the simulated balance to `1 ETH`. Each simulation included `CREATE2`
clone creation through `GlauxEntry`. Raw P-256 used the live `0x100` precompile. Each WebAuthn
P-256 birth made five calls to `0x100`.

The table reports gas units. `callGas` denotes `callGasLimit` and `pvg`
denotes `preVerificationGas`. A dash means the measurement was unreported.
**PASS** applies only to the returned `verificationGasLimit` under
[`LIM-060`](#scenarios-and-public-mempool-limits) (strictly below 500,000).

| Sepolia network | Birth profile | Bundler | `verificationGasLimit` | `callGas` | `pvg` | `LIM-060` |
| --- | --- | --- | ---: | ---: | ---: | --- |
| Base | secp256k1 | Candide | 338,845 | 77,707 | 65,857 | PASS |
| Base | secp256k1 | Pimlico | 407,655 | 82,407 | 68,064 | PASS |
| Base | P-256 raw | Candide | 369,464 | 77,707 | 79,729 | PASS |
| Base | P-256 raw | Pimlico | 447,206 | 82,407 | 74,235 | PASS |
| Base | WebAuthn P-256 | Candide | 413,629 | 77,707 | 101,599 | PASS |
| Base | WebAuthn P-256 | Pimlico | 496,644 | 82,407 | 84,175 | PASS |
| Arbitrum | secp256k1 | Candide | 338,845 | 77,707 | 108,065 | PASS |
| Arbitrum | secp256k1 | Pimlico | 407,655 | 82,407 | 115,391 | PASS |
| Arbitrum | P-256 raw | Candide | 369,464 | 77,707 | 127,682 | PASS |
| Arbitrum | P-256 raw | Pimlico | 447,206 | 82,407 | 127,387 | PASS |
| Arbitrum | WebAuthn P-256 | Candide | 413,629 | 77,707 | 153,301 | PASS |
| Arbitrum | WebAuthn P-256 | Pimlico | 496,644 | 82,407 | 142,386 | PASS |
| Ethereum | secp256k1 | Candide | 580,748 | 78,772 | 159,104 | Exceeds |
| Ethereum | secp256k1 | Pimlico | 704,285 | 82,407 | 169,167 | Exceeds |
| Ethereum | P-256 raw | Candide | 611,367 | — | 164,708 | Exceeds |
| Ethereum | P-256 raw | Pimlico | 743,836 | — | 175,336 | Exceeds |
| Ethereum | WebAuthn P-256 | Candide | 655,532 | — | 192,299 | Exceeds |
| Ethereum | WebAuthn P-256 | Pimlico | 793,274 | — | 206,506 | Exceeds |

Ethereum Sepolia's state-creation repricing pushed even the secp256k1
control above the limit. On that network, `qualify_network` measured cold
account access at 3,000 gas, 15.4% above 2,600 gas.

### Oversized PQ payloads

Separate estimates used a placeholder sender and two packed UserOp sizes
above the 8,192 B limit. The 8,320 B payload carried a single
`SLH-DSA-SHA2-128s` signature. The 16,256 B payload carried a `2-of-4` pair.
On all three networks, both bundlers passed both sizes through the JSON-RPC
parser to EVM simulation, which returned `AA23`. This establishes only that
the payloads reached simulation. Funded `eth_sendUserOperation` admission
and on-chain inclusion remain `pending-live-run`.

## Scenarios and public-mempool limits

The columns cover Sepolia only. Pending cells denote `pending-live-run`.

| Scenario | Ethereum | Base | Arbitrum | Structural assessment and transport |
| --- | --- | --- | --- | --- |
| Single `GlauxSlhVerifier` verification | `true` | `true` | `true` | [Read-only verifier calls](#verifier-calls) succeeded. Reference SLH verification exceeds the ERC-4337 validation gas cap. The size limit applies to the complete packed UserOp. |
| Hybrid birth with dormant PQ reserve | Pending | Pending | Pending | Use `GlauxEntry` in a native EOA transaction. Birth verifies possession of the PQ keys even though ordinary classical spending leaves the reserve dormant. |
| `MIGRA` with `2-of-m` SLH-DSA | Pending | Pending | Pending | Deliver the transition to the account in a native EOA transaction. Two proof entries alone occupy 15,778 B, before adding the opening, operation fields, or ABI framing. |
| Native `n = 0` PQ-only birth | Pending | Pending | Pending | Use the native `GlauxEntry` path and native birth format. The full birth proofs cross the public-mempool limits. |
| Built-in `pqSpend` vs compact daily PQ session | Pending | Pending | Pending | Use a native EOA transaction for built-in `pqSpend` with the full proof pair. Test compact sessions separately. Compact signatures can fit the size limit while their verification gas exceeds the gas cap. |
| Commercial ERC-4337 bundler admission | Pending | Pending | Pending | [Signed birth estimates](#commercial-erc-4337-bundler-simulations) and [oversized payload probes](#oversized-pq-payloads) cover simulation only. Admission requires a separate submission response for each provider and profile. |

- `LIM-010` sets `MAX_USEROP_SIZE = 8,192 B`. The probe counts
  `abi.encode(PackedUserOperation)` for EntryPoint v0.7, including factory and
  paymaster packing, dynamic length words, and ABI padding. The flag is true
  above 8,192 B. The 7,856 B SLH-DSA-SHA2-128s signature alone fits, while the
  minimal packed v0.7 UserOp carrying that signature is 8,320 B.
- `LIM-060` requires each of `verificationGasLimit` and
  `paymasterVerificationGasLimit` to be below 500,000. The flag is true at
  500,000 or more. `LIM-030` adds 4,000 gas to measured validation usage for
  each applicable limit. The probe checks the supplied fields and keeps
  the bundler's returned estimate separate.
- The reference SLH corpus measured 812,127–822,187 gas per verifier call
  (`source: "local-measured"`, reference corpus). Transaction and account
  validation overheads have their own measurements.

[ERC-7562](https://eips.ethereum.org/EIPS/eip-7562) ·
[Reference verifier and native birth specification](spec/spec-part-02.md#58-atomic-creation-with-full-proofs) ·
[PQ proof encoding](post-quantum.md)

## Record a probe

Run the tools from the repository root. Start with a dry run to check payloads
and limits without connecting to a provider. The optional metrics flag adds
structural fields to the existing dry-run payload list.

```sh
python3 -m scripts.bundler.probe_bundler --dry-run --report-metrics \
  --json-out dry-run.json
```

Add `--ops-json signed-ops.json` for the actual profiles under study. The
file contains a list of objects with `profile`, `phase`, and `operation`
keys. The probe forwards the operation as supplied. The built-in profiles use
unsigned placeholders and only exercise RPC availability and error classification.
Use signed, reproducible test vectors for reported bundler observations, with
the release, contract code hashes, and test conditions recorded alongside the run.

The example below performs a read-only estimate on Base Sepolia. Use
`11155111` for Ethereum Sepolia and `421614` for Arbitrum Sepolia.
Mainnet IDs are `1`, `8453`, and `42161` respectively. Use endpoint
environment variables and publish the provider's public name.

```sh
python3 -m scripts.bundler.probe_bundler --rpc-url "$BUNDLER_RPC_URL" \
  --chain-id 84532 --ops-json signed-ops.json --json-out estimate.json
```

- `simulation_verdict` records the estimation RPC response. An estimation
  rejection can occur during the bundler's policy checks, before EVM
  simulation. `bundler_admission` records the separate response from
  `eth_sendUserOperation`. An accepted submission returns a UserOperation
  hash and may still await inclusion.
- For an authorized test transaction, add `--submit` to the estimate command.
  The probe estimates and then submits each supplied operation, including
  those with rejected estimates, to capture the admission response. This
  sends signed operations that can be included and charge fees. The probe
  checks for a receipt once. For a later check, run the command with
  `--userop-hash "$USEROP_HASH"` and an operations file containing just that
  operation. It reads the receipt without re-estimating or resubmitting.
- For a native scenario use `--rpc-url "$CHAIN_RPC_URL" --chain-id 84532`
  with `--native-call-json native-call.json` for `eth_estimateGas` or
  `--tx-hash "$TRANSACTION_HASH"` for an existing transaction receipt.
  A native estimate checks whether the call reverts. Check return values
  separately for calls such as the standalone verifier.
- `rejection_reason` gives the reported rule or classification, such as
  `MAX_USEROP_SIZE`, `LIM-060`, or `precompile_0x100_rejected`.
  The JSON preserves the redacted estimation and submission messages.
  A static limit flag alone leaves the live verdict fields empty.

[ERC-4337 JSON-RPC stages and receipt fields](https://eips.ethereum.org/EIPS/eip-7769)

## Compare inclusion gas and data costs

`onchain_inclusion_gas` comes from `actualGasUsed` for a UserOperation or
`gasUsed` for a native transaction. The report also includes the transaction
hash, block number, and execution success when a receipt is available.

| Chain | Data component to report |
| --- | --- |
| Ethereum | EIP-7623 applies a calldata floor to total transaction gas. The floor is `21,000 + 10 × (zero bytes + 4 × nonzero bytes)`. The receipt gas reflects the transaction charge and `l1_data_fee_wei` is null. [EIP-7623](https://eips.ethereum.org/EIPS/eip-7623) |
| Base | Use the OP Stack transaction receipt's `l1Fee` as `l1_data_fee_wei`. [Base network fees](https://docs.base.org/specifications/transactions/network-fees) |
| Arbitrum | Calculate `l1_data_fee_wei` as `gasUsedForL1 × effectiveGasPrice`. The L1 gas component is already part of total transaction gas. [Arbitrum gas and fees](https://docs.arbitrum.io/how-arbitrum-works/deep-dives/gas-and-fees) |

Rollup fees have transaction scope. A bundle containing several UserOps has
one transaction-level data fee. Use single-operation bundles for direct fee
comparisons, or report the bundle total with its scope. Missing receipt
fields stay null.

## Build the artifacts

Each input JSON object names a `chain` (`ethereum`, `base`, `arbitrum`),
a `scenario` (`single-slh-verifier`, `hybrid-birth`, `migra`,
`pq-only-birth`, `pq-spend-vs-session`, `commercial-bundler-admission`),
and its provenance. One input can contain multiple observations from the same
source. Use separate inputs for each release, provider, or run.

| Provenance | Required evidence |
| --- | --- |
| `v0.6.0-candidate` | Identifies the frozen `v0.6.0` k1 baseline. Use `source: "local-measured"` with a reproducible reference and local measurements, or `source: "live-probe"` with checked-chain probe data for its recorded deployments. |
| `historical-v0.4.0` | The same source rules, with evidence from `v0.4.0`. Historical observations leave candidate coverage pending. |
| `local-simulation` | `source: "local-measured"` with a bench reference and local measurements. An optional `release` records the tested version. Use `release: "v0.15.0"` for measurements of the local k2 candidate. |
| `pending-live-run` | `status: "pending-live-run"` with optional structural measurements or a dry-run payload list. |

For local measurements, pass a `reference` identifying the reproducible
bench run and a `measurements` list. Each row accepts `profile`, `phase`,
`serialized_bytes`, `calldata_bytes`, `verification_gas_limit`,
`paymaster_verification_gas_limit`, `local_execution_gas`,
`local_verification_gas_used`, `local_paymaster_gas_used`, and
`local_simulation_verdict` (either `accepted` or `rejected`). Use only
observed local results under this source label.

For a live input, place the probe's JSON object in the `probe` field. Signed
bundler reports require a public `provider` label. The matrix checks the
declared provenance, chain ID, RPC stages, and receipt evidence. This offline
validation relies on the operator to identify the tested bytecode and supply
genuine probe output. RPC URLs and credentials belong outside the published
inputs and artifacts. Error text is redacted before publication.

Wrap the dry-run output and generate both artifacts with the following
commands. The generated grid always covers all six scenarios on the three
chains. Additional inputs use the same schema.

```sh
python3 -c '
import json
from pathlib import Path
report = json.loads(Path("dry-run.json").read_text())
print(json.dumps({
    "chain": "base",
    "scenario": "commercial-bundler-admission",
    "provenance": "pending-live-run",
    "status": "pending-live-run",
    "probe": report,
}))
' > base-structural.json

python3 -m scripts.bundler.pq_aa_matrix base-structural.json \
  --json-out matrix.json --markdown-out matrix.md
```
