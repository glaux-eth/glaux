# Public recovery proof runbook

This is the collection and verification procedure for [issue #46](https://github.com/glaux-eth/glaux/issues/46). A funded testnet run supplies the public bundle separately. This page contains no broadcast results. The [recovery walkthrough](recovery-walkthrough.md) describes the account lifetime and failure boundaries.

> **Status** — Release `v0.8.0` (2026-12-13) is an unaudited, unbroadcast candidate for the local test bench only (core contracts frozen at `v0.6.0` `d7dfcb46`, opt-in `src/modules/` expanded). Do not use it to hold real funds. The procedure below is for a separate funded testnet run with an explicitly pinned candidate.

## Verify a published bundle

Use Python 3.11 or later and [the standalone verifier](../scripts/tools/verify_recovery_proof.py). It uses the standard library and needs no Foundry installation, wallet, repository imports or glaux service. Save the published file as `proof.json`. Check the publisher's file digest and compare all six manifest addresses and runtime hashes with the independently obtained release manifest before trusting the result.

```sh
python3 scripts/tools/verify_recovery_proof.py --bundle proof.json --offline
python3 scripts/tools/verify_recovery_proof.py --bundle proof.json \
  --rpc-origin "$ETHEREUM_SEPOLIA_RPC" --rpc-lagging "$ARBITRUM_SEPOLIA_RPC"
```

Choose exactly one mode. Use independent HTTPS endpoints with historical state, receipts and transaction inputs. Plain HTTP is accepted only for loopback hosts. No method submits a transaction. The tool refuses redirects and replies larger than 1 MiB. RPC failures never fall back to an offline pass.

- Exit 0 prints one JSON verdict on stdout with `ok`, `mode`, `canonical`, `signer_class`, `chain_pair` and `account`. For this demonstration require `[11155111,421614]` in that order.
- Exit 1 prints the first failed check on stderr, for example `{"ok":false,"check":"rpc.lagging.delivery.status"}`. Exit 2 indicates invalid arguments. Check the named field, transaction or endpoint and repeat verification against the original artifact.
- Offline verification reconstructs the address, keys, classical signatures, signed operations, full commitments, reserve root and expected events. It checks the recorded negative probes and evidence hashes. A consistent file alone cannot establish inclusion, funding, execution or an actual RPC rejection.
- RPC mode first runs every offline check. It then uses `eth_chainId`, historical `eth_getCode`, `eth_getBalance`, `eth_getTransactionReceipt`, `eth_getTransactionByHash` and `eth_call`. It verifies each positive transaction, its input, block, target and logs, the six runtime Keccak-256 hashes, the exact 52-byte clone, packed `state()` and `pqRoot()` at each receipt block. It repeats both negative probes. Missing archive data or missing revert bytes fail verification.

## Collect the six steps

1. **Pin and deploy the candidate.** Record the release, source revision and non-canonical manifest. Deploy the identical six-node DAG on Ethereum Sepolia (origin, 11155111) and Arbitrum Sepolia (lagging, 421614). In the operator environment run `python3 -m scripts.testnet.qualify_network --networks ethereum-sepolia,arbitrum-sepolia --manifest "$MANIFEST"`. Retain the qualification reports and check each deployed runtime pin. The qualifier has its own dependencies. External verification uses only the standalone script.
2. **Create and fund the personal account.** Use four distinct classical seats in order A, B, C, D. Keep the exit pair C+D disjoint from the daily pair A+B. Save the public descriptor and complete zero-salt `BirthSegment` with possession proofs. Derive the CREATE2 address and prefund that same address on both networks with test ETH before deploying either copy. On origin call `GlauxEntry` with the birth prefix only. Leave the lagging address without code.
3. **Spend with A+B on origin.** Submit a direct native `glaux.spend` to the account with at least one call, for example a small test transfer. Choose an expiry that covers both later rejection probes. Save this successful input verbatim.
4. **Simulate loss.** Retire A+B and remove access to the phone, cloud sync and original wallet client. Move to a clean recovery environment with C+D, the public locator, birth and signed history. Use no new signatures from A+B.
5. **Recover on origin.** Submit two separate `glaux.config` transactions. C+D authorize both REPLACE blocks with incoming possession proofs, first A to E at seat 0, then B to F at seat 1. Use six distinct key materials across the demonstration. Save both signed blocks. Submit a direct E+F spend and run the retired-pair probe below at its receipt block.
6. **Recover on the untouched chain.** Check the funded address still has `eth_getCode == "0x"`. Send one `GlauxEntry` transaction with the identical birth prefix, the two ordered signed blocks and an E+F spend signed for Arbitrum Sepolia. Confirm the final address, commitment, reserve root and update counter match origin. Repeat the retired-pair probe at this delivery block.

Use separate, increasing block numbers for the five origin transactions. Wait for finality and avoid other operations on the account during collection. Capture the pre-delivery code and positive balance at the parent of the first receipt on **each** chain. Use block numbers throughout, never `latest`. Publish the bundle, its SHA-256, the manifest, qualification reports and a before/after table with links to the actual transactions from the funded run.

### Expected state table

The table gives expected transitions. Replace the symbolic commitments and root with the collected words in the public report. Each row starts from the preceding row on that chain. Both start funded and undeployed.

| Chain | Bundle step | Active seats after | Commitment | pqRoot | updateNonce | Native nonce |
| --- | --- | --- | --- | --- | ---: | ---: |
| Origin | `birth` | A B C D | initial | R | 0 | 0 |
| Origin | `initial_spend` | A B C D | initial | R | 0 | 1 |
| Origin | `replace_a` | E B C D | first replacement | R | 1 | 1 |
| Origin | `replace_b` | E F C D | final | R | 2 | 1 |
| Origin | `spend` | E F C D | final | R | 2 | 2 |
| Lagging | `delivery` | E F C D | final | R | 2 | 1 |

### Retired-pair probe

At each chain's final receipt block, issue `eth_call` with `{"to": account, "data": initial_spend.input}` and the block quantity as the second parameter. Record the exact input and error data. Require JSON-RPC execution error code `3` and exactly `0x07cc321c` (`BadConfig()`). If a provider hides revert data, use a provider that exposes it. An expired request, transport error, generic revert or successful call fails this test.

The [native spend checks](spec/spec-part-03.md#71-native-spending) verify expiry and the opening before authenticating the chain-specific nonce and votes. The previously accepted A+B opening must now fail at the commitment check on both copies. This tests the retired configuration without requiring fresh A+B signatures. Never broadcast the replay or substitute a failed transaction receipt.

## Bundle JSON schema

Use a single UTF-8 JSON object with unique keys, integer numbers and no extra schema fields. Byte strings, 20-byte addresses and 32-byte hashes use `0x` followed by pairs of lower-case hex digits, as RPC replies encode them. The verifier rejects upper-case digits, including EIP-55 checksummed addresses copied from a manifest. Use minimal hex quantities such as `0x1` for RPC numbers. Preserve the RPC representation in the recorded input and receipt. The following tables define all fields. A complete **synthetic** instance is constructed by `fixture()` in [the tests](../scripts/tools/test_verify_recovery_proof.py). The tests also cover every signer kind, a nonzero reserve root and the contract vectors under `test/vectors`.

| Top-level key | Required value |
| --- | --- |
| `schema` | `"glaux.recovery-proof.v1"` |
| `canonical` | Boolean `false` |
| `signer_class` | `"software"` or `"hardware"`. Use software if any signer is simulated or software-based. Describe mixed custody in the report. |
| `limits` | `{"correlated_domains":true,"gas_required":true,"signed_history_required":true,"lagging_chain_race":true}` |
| `manifest` | Object keyed by exactly `F`, `V`, `C`, `R`, `I`, `Entry`. Each node contains `address` and `runtime_codehash` copied from `nick_dag.nodes` and lower-cased. Map manifest role `E` to `Entry`. Use the materialized runtime hash. Zero and empty-code pins are rejected. |
| `origin`, `lagging` | One chain object each, defined below |
| `chain_pair` (optional) | Ordered pair of distinct integer chain IDs greater than 1 for an explicitly declared alternate test pair. Omission selects the two Sepolias. Alternate pairs cannot establish the named Sepolia result. |

Each chain object contains the following fields.

| Key | Value |
| --- | --- |
| `chainId` | Integer matching the corresponding member of the pair |
| `account` | Same CREATE2 address on both chains |
| `codehashes` | Object mapping each of the six manifest roles to the observed runtime Keccak-256, equal to its pin |
| `pre_delivery_code`, `balance` | Exactly `"0x"` and the positive wei quantity from the first receipt's parent block |
| Step names from the table | Five transaction objects on origin, one on lagging. Use the exact names as keys. |
| `negative` | Object containing `blockNumber` (last receipt block quantity), `input` (original A+B calldata) and `revertData` (the four-byte error selector) |

Each transaction object contains the following fields.

| Key | Value |
| --- | --- |
| `input` | Full transaction input bytes from `eth_getTransactionByHash` |
| `receipt` | Raw successful receipt result object. Include at least nonzero `transactionHash`, nonzero `blockHash`, `blockNumber`, `to`, `status` equal to `"0x1"` and the complete ordered `logs` array. Every log includes `address`, `topics` and `data`. Preserve non-account logs too. |
| `trace` (optional) | Nonempty JSON trace object or array, included in the checksum. Traces are supplementary and are never requested from RPC. |
| `sha256` | Lower-case 64-digit SHA-256 without a prefix, computed as below |
| `after` | Object with full `commitment` and `pqRoot` words and integer `updateNonce` and `nonce` from the state table |

Compute each checksum over the input, receipt and optional trace, excluding the derived state and the checksum field itself. Hash the exact compact serialization below, with no trailing newline.

```python
import hashlib
import json

evidence = {k: tx[k] for k in ("input", "receipt", "trace") if k in tx}
encoded = json.dumps(evidence, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("utf-8")
tx["sha256"] = hashlib.sha256(encoded).hexdigest()
```

### Reconstruct the evidence

Use the [compact encodings](spec/spec-part-02.md#56-compact-calldata-format) and [commitment rules](spec/spec-part-02.md#53-configuration-commitment). All concatenations below operate on bytes. Use Ethereum Keccak-256. The script includes the permutation because standard SHA3-256 uses different padding.

- The birth prefix is the initial commitment, two-byte big-endian segment length and complete `BirthSegment`. The clone salt is the initial commitment. The deployer is the deterministic deployment proxy. The verifier derives the clone init code from role `I`.
- Compute each slot as the hash of kind byte and key material. R is zero for four zero fingerprints. Otherwise R is the hash of `0x12`, the four-byte epoch 1 and four fingerprints. Compute X as the hash of `0x11`, R and the current salt. The commitment is the hash of `0x1004`, the four ordered slot hashes and X. Each replacement changes one slot and supplies the next salt.
- Lagging input is the full origin birth prefix followed by the four-byte selector for `glaux.updateAndSpend`, count byte `0x02`, both origin config inputs without their selectors, and the final chain-specific spend body without a spend selector.
- Check [event order](spec/spec-part-03.md#710-errors-and-events). Birth emits `Configured` then four indexed `Discover` logs. Each replacement emits `KeyChanged` then `Discover`. Anonymous `Executed` has the spend digest as its only topic and empty data. The final state word binds the high 192 commitment bits, anchored and rotated flags, 16-bit update counter and 40-bit spend nonce. The full commitment comes from the opening.

## Declared Limits

- **Testnets and custody.** This unaudited demonstration requires `canonical: false`. Use test funds only. Signer class, simulated loss and independence of the recovery environment are operator disclosures. Signatures alone cannot establish physical device isolation.
- **Correlated domains.** A+B can share one compromise domain through a phone, session or sync account. C+D must remain available outside it. All pairs have equal on-chain authority.
- **Gas and history.** A submitter needs native gas on each target network. Preserve the locator, birth proofs and complete ordered signed history independently. Missing artifacts, pruned RPC data or conflicting signed branches can prevent recovery.
- **Lagging-chain race.** Old authority remains usable on a copy until replacement lands there. Atomic delivery closes the gap within the transaction. An earlier transaction can still win the race. Deliver promptly on every funded network.
- **Evidence boundaries.** In-file hashes detect changes relative to the recorded digests. Anyone can replace a bundle and its hashes. Verify the manifest independently and use trusted archival RPCs for inclusion and state. Offline reserve checks cover fingerprint order, proof lengths, public-key hashes and root reconstruction. SLH-DSA verification relies on successful initialization by the pinned contracts. The script does not authenticate consensus, measure signer independence or establish a global order between separate chain clocks.
