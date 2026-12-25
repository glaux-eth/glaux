# ERC-4337 bundler qualification and ERC-6492 verification

This page describes three pieces of evidence for the ERC-4337 and ERC-6492 paths of the account, and the limits of each:

1. A runtime probe that asks a live bundler how it answers EntryPoint v0.7 gas estimation for three signature profiles.
2. A local validation matrix that runs `validateUserOp` and `execute4337WithCallGas` against the EntryPoint v0.7 runtime in the test bench.
3. An end-to-end ERC-6492 suite that verifies signatures of counterfactual, deployed, rotated, and migrated accounts.

The [2026-12-21 read-only probes](pq-aa-matrix.md) on `v0.6.0` verified a deployless ERC-6492 signature on all four Sepolia networks. ERC-4337 birth estimates met the verification gas limit only on Base, Arbitrum and OP Sepolia. On Ethereum Sepolia, Pimlico estimated `714,172` gas for raw P-256 and Candide returned `AA13`. Bundler admission and verification by third-party ERC-6492 services remain open. See the [earlier deployment record](evidence.md#public-testnet-candidate-deployment-canonical-false) and [client guidance](client-guidance.md#submitting-creation-native-path-erc-4337-and-erc-6492).

## Runtime bundler qualification probe

[`scripts/bundler/probe_bundler.py`](../scripts/bundler/probe_bundler.py) asks one bundler two things over JSON-RPC:

- `eth_supportedEntryPoints`: whether EntryPoint v0.7 (`0x0000000071727De22E5E9d8BAf0edAc6f37da032`) is listed. If it is not, the probe stops there.
- `eth_estimateUserOperationGas`: one call per signature profile and phase, sent to EntryPoint v0.7.

| Profile | Placeholder `verificationGasLimit` | Shape |
| --- | --- | --- |
| `p256_precompile_0x100` | 200,000 | 64-byte placeholder signature |
| `p256_software_fallback` | 900,000 | 64-byte placeholder signature |
| `secp256k1_raw` | 150,000 | 65-byte placeholder signature |

Each profile runs in two phases: `birth` (nonce `0`, a placeholder `factory` and `factoryData`, and 500,000 extra verification gas) and `post_birth` (nonce `1`, no factory). All operations use zero fees, so no deposit or balance is involved.

### Usage

```sh
# Print the six unsigned estimation payloads; nothing is sent.
python -m scripts.bundler.probe_bundler --dry-run

# Probe a live bundler; optionally also write the JSON report to a file.
python -m scripts.bundler.probe_bundler --rpc-url https://bundler.example --json-out report.json

# Probe a live bundler with real signed UserOperations against a deployed or counterfactual account.
python -m scripts.bundler.probe_bundler --rpc-url https://bundler.example --ops-json signed-ops.json
```

- `--rpc-url` must start with `https://` (plain `http://` requires `--allow-insecure-rpc`), and is required unless `--dry-run` is given.
- `--ops-json` supplies custom signed `PackedUserOperation` entries (`[{"profile": ..., "phase": ..., "operation": {...}}]`, or wrapped under `"operations"`) so a live bundler actually executes `validateUserOp` (including P-256 `0x100` checks) instead of stopping at placeholder `AA13`/`AA20` errors.
- `--json-out` writes the same JSON document that is printed to standard output.

| Exit code | Meaning |
| --- | --- |
| `0` | Successful dry run, accepted estimates, accepted native simulation, or a verified receipt lookup. With `--submit`, all estimates and submissions must be accepted. A pending receipt after an accepted submission is allowed. |
| `1` | The bundler does not list EntryPoint v0.7, an estimate or submission is rejected, a native simulation reverts, or an explicit `--userop-hash` or `--tx-hash` lookup returns a pending receipt. |
| `2` | Invalid arguments or input, including a refused RPC URL, a confirmed chain ID mismatch, or an unwritable `--json-out`. |
| `3` | Network, transport or RPC failure, including a failed chain ID lookup, malformed RPC response, or invalid receipt evidence. An RPC failure takes precedence over a rejection in the same run. |

A successful receipt lookup confirms inclusion. Read `onchain_success` to determine whether the included call executed successfully.

### What the probe sends and what it reports

- **No keys required for built-in profiles.** In the default profile run (without `--ops-json`), senders, factory data, and signatures are fixed public placeholders of the right shape, so neither a dry run nor a default live probe needs a private key. With `--ops-json`, the probe reads pre-signed public `PackedUserOperation` JSON payloads and still never touches private keys.
- **No secrets in the report.** The report never contains the RPC URL, which may embed an API key. Requests carry the generic `User-Agent: erc4337-bundler-probe`.
- **Structured JSON.** The live report holds `entrypoint`, `entrypoint_supported`, `supported_entrypoints`, `entrypoint_error`, and one `results` entry per profile and phase with an `outcome` object: `category`, `aa_code`, `error_code`, `verification_gas_limit`, `message` (truncated to 300 characters), and `rejection_rule`.
- **One category per answer**, assigned with a fixed precedence:
  1. `userop_size_exceeded`: an explicit UserOperation size rejection (`MAX_USEROP_SIZE`, `LIM-010`, or a message that the user operation is too large). This category always sets `rejection_rule` to `MAX_USEROP_SIZE`.
  2. `precompile_0x100_rejected`: the error names RIP-7212, EIP-7951, `P256VERIFY`, or the full 20-byte P-256 precompile address. A short `0x100` needs call-target, precompile, opcode, or ERC-7562 context. An ERC-7562 violation (code `-32502` or text naming ERC-7562) can also identify P-256/secp256r1 or mention a precompile without naming another low address.
  3. `verification_gas_exceeded` (EntryPoint gas codes) covers `AA26`, `AA36`, `AA40`, `AA41`, and `AA95`. EntryPoint v0.7 uses `AA36` when paymaster validation exceeds its gas limit and `AA95` when the bundle itself has insufficient gas.
  4. `signature_error` covers `AA24` and `AA34`. The account or paymaster returned validation data that failed the EntryPoint signature or aggregator check.
  5. `verification_gas_exceeded` also covers explicit verification gas limit or out-of-gas wording, including `out-of-gas`, `out_of_gas` and `OOG`. The probe ignores ambiguous alternatives such as `reverted (or OOG)` and gas wording in an execution-phase revert (`-32521`).
  6. `aa_validation_error` covers other `AAxx` codes. An `AA23` with empty revert data stays in this category because both a bare revert and gas exhaustion can produce empty data.
  7. `rpc_or_transport_error`: everything else, including an unreachable endpoint or a malformed response.

  A successful estimate is `accepted` and records the returned `verificationGasLimit`. Outside the size category, `rejection_rule` is `LIM-060` when the error text names `LIM-060` or `MAX_VERIFICATION_GAS`, and `null` otherwise. A rejected result reports its `rejection_reason` from `rejection_rule` first, then the precompile category, then the `AAxx` code or category.

For the built-in unsigned placeholder profiles, a category describes how the bundler treats that shape (`EntryPoint` reachability and error classification), not a verdict on a signed Glaux operation; passing real signed operations via `--ops-json` exercises full `validateUserOp` (including P-256 `0x100` checks). The probe's unit tests in [`scripts/bundler/tests/test_probe_bundler.py`](../scripts/bundler/tests/test_probe_bundler.py) run offline through a fake transport and fail if any test reaches the network.

### Call gas of signed operations: existing vs empty recipients

The built-in profiles stop at validation, so they never exercise the call guard of `execute4337WithCallGas`. A signed `--ops-json` operation does, and its `callGasLimit` must cover two different bases ([Specification §7.1](spec/spec-part-03.md#71-native-spending)):

| Recipient of the call | Guard base on top of `minCallGas` | What the base covers at the L1 reference pricing |
| --- | --- | --- |
| An account with balance or code, or any call without value | `CALL_OVERHEAD = 39,456` gas | A cold access to the target and to its delegation, the value transfer and the local instructions (`14,456` gas), with headroom |
| An account with no balance and no code, called with value | `CALL_OVERHEAD_NEW_ACCOUNT = 250,000` gas | The state-creation call (`36,600` gas: cold access, value transfer, account creation), the cold access of the delegation and the local instructions (`39,456` gas), with headroom for a network that reprices state creation |

An estimate taken against a funded recipient therefore underfunds a value transfer to an empty one by about `210,544` gas plus its 1/63 share. The [comparative fixtures](e8-comparative-fixtures.md) measure that shift locally. The testnet qualifier [`scripts/testnet/qualify_network.py`](../scripts/testnet/qualify_network.py) measures the state-creation `CALL` and a cold access on each network and fails its `call_overhead` check when the projection for an empty recipient exceeds `250,000` gas, when the projection for an existing recipient exceeds `39,456` gas, or when the probe is unavailable.

## Local ERC-4337 validation matrix

[`test/erc4337/BundlerValidationMatrix.t.sol`](../test/erc4337/BundlerValidationMatrix.t.sol) runs against the EntryPoint v0.7 chain runtime installed at its canonical address by the test base, using the bundle helpers of [`test/account/EconomicPortsKit.sol`](../test/account/EconomicPortsKit.sol). No case is skipped: where a fork lacks a backend, the test asserts the behaviour of the path that fork takes.

| Test | What it checks |
| --- | --- |
| `test_validateUserOp_secp256k1Quorum_storageAndOpcodeProfile` | A 2-of-3 secp256k1 quorum (raw and EIP-712 seats) validates as the EntryPoint with `validationData == validUntil << 160` (signature-failure field `0`, `validAfter` `0`). Under `vm.record()` / `vm.accesses`, validation writes no storage, reads only the account's own slots, and leaves at least 4,000 gas unused under the signed `verificationGasLimit` of 499,999. Under the state-diff recorder, it performs no `CREATE`, `SELFDESTRUCT`, `BALANCE`, or value transfer, and touches no P-256 backend. The same operation then runs through `handleOps`, and `execute4337WithCallGas` performs its transfer. |
| `test_validateUserOp_p256Precompile0x100_vsSoftwareFallback` | Two P-256 seats. The test detects the `0x100` backend at run time with the same known vector the account uses ([`src/lib/GlauxVerify.sol`](../src/lib/GlauxVerify.sol)). When `0x100` is present (Osaka), the operation uses a `verificationGasLimit` of 499,999 and validation never reaches the software verifier. When `0x100` is absent (Prague), the operation uses the bundle fixture's 3,000,000 gas limit and validation calls the software verifier once per seat. The test then places the software verifier's code at `0x100` and measures the same operation using less gas without calling the software verifier address. Each measured run leaves at least 4,000 gas unused under its operation's limit. On both forks the software verifier accepts both seat votes directly, and the operation runs through `handleOps`. Gas figures are emitted as test logs. |
| `test_validateUserOp_rejectsNonEntryPointAndBadState` | `validateUserOp` returns `1` with no prefund `CALL` and no storage write for every caller other than the EntryPoint, for `LOCK`, for `MODE_PQ` with no module, and for an uninitialized clone whose signature carries no birth segment. Through `handleOps`, `LOCK` yields `FailedOp(0, "AA24 signature error")`, and the same operation runs once `LOCK` is cleared. |
| `test_execute4337_rejectsStaleExpectedConfigOrUpdateNonce` | One bundle with two operations of the same account, both validated before either executes. The first rotates a key (`SEL_CONFIG` by a self-call, `updateNonce` `0 -> 1`). The second carries the old `expectedConfig` and `expectedUpdateNonce`: its execution reverts with exactly `BadConfig()`, and none of its calls runs. Called directly afterwards, any stale pair is `BadConfig()` without effects, and the current pair runs. |
| `test_validateUserOp_prefundTransferAndZeroPrefund` | With fees and no deposit, the account pays exactly `missingAccountFunds = requiredPrefund` in one empty `CALL`. The unused part stays as deposit, and the beneficiary receives the actual cost. With a covering deposit, `missingAccountFunds` is `0` and the account makes no `CALL` to the EntryPoint. Called directly, validation with `0` succeeds without a `CALL`, and a positive amount is credited to the deposit. |

### ERC-7562 limits and post-quantum creation

The matrix checks the ABI-encoded user operation size against `MAX_USEROP_SIZE = 8,192 B`. It checks that the secp256k1 quorum, fee operations, and native P-256 operation declare `verificationGasLimit < 500,000` (LIM-060). The directly profiled quorum and P-256 runs also check that measured validation gas plus 4,000 is at most the operation's declared limit (the LIM-030 margin). These are local EVM checks. Canonical mempool admission requires separate bundler simulation.

Creation with post-quantum fingerprints (`m >= 1`) cannot meet these limits. A `PqPair` alone is 15,778 bytes, and a single SLH-DSA possession verification costs more than 500,000 gas. [`test/pqa/PqaUserOp.t.sol`](../test/pqa/PqaUserOp.t.sol) measures both: for every birth vector with fingerprints, the user operation is larger than 8,192 bytes, and the cheapest possession verification exceeds the verification gas limit. Such accounts are therefore created through the native `GlauxEntry` path, which carries `c(32) ‖ birthLen(2) ‖ BirthSegment ‖ accountCallData` in one ordinary transaction ([Specification 5.8](spec/spec-part-02.md#58-atomic-creation-with-full-proofs), [Specification 7.2](spec/spec-part-03.md#72-erc-4337-spending), [Specification 10.4](spec/spec-part-04.md#104-limits-and-qualification-gates)).

Accounts without fingerprints (`m = 0`) can be created through ERC-4337 `initCode` or by a birth segment appended to the signature. Whether a given bundler admits these operations, including P-256 calls to `0x100` during validation, is the question the runtime probe above exists to answer.

## End-to-end ERC-6492 verification

[`test/entry/GlauxErc6492E2E.t.sol`](../test/entry/GlauxErc6492E2E.t.sol) checks ERC-6492 signatures end to end, with the real `GlauxEntry` factory format `c(32) ‖ birthLen(2) ‖ BirthSegment` and no trailing account call data ([Specification 7.3](spec/spec-part-03.md#73-message-signatures)).

- **Verifier side.** `UniversalSigValidator6492` is written from the ERC-6492 text. It unwraps `abi.encode(factory, factoryCalldata, innerSig) ‖ magic`, deploys through the factory when the signer has no code, and then asks ERC-1271. `ValidateSigOffchain6492` runs the same check inside a constructor that always reverts with a one-byte verdict, so a counterfactual deployment never persists. The documented departures from the reference are that a failed or non-deploying factory call, or a reverting ERC-1271 call, answers `false` instead of reverting, and that the EOA `ecrecover` fallback is omitted.
- **Counterfactual.** 2-of-3 and 2-of-4 signatures over all four curve key types verify off-chain and leave no code or state. With side effects, they deploy the account through `GlauxEntry` and are accepted.
- **Already deployed.** A wrapped signature skips the factory, and both wrapped and unwrapped signatures are accepted, on-chain and off-chain.
- **Negatives.** One vote, a foreign signer, an expired or zero `validUntil`, another `chainId`, a wrong commitment, and a factory that does not deploy are all rejected. Where the account was not yet deployed, it stays undeployed.
- **After a key rotation.** After `REPLACE` of a slot, a signature by the retired key is rejected under both the old and the new opening, and the replacement key is accepted.
- **After `MIGRA`.** With no module, `isValidSignature` returns `0xffffffff`, even for a valid curve signature. An admissible module pinned by its code hash answers for itself, wrapped or not. When the pinned code hash differs, the port closes again ([Specification 5.10](spec/spec-part-02.md#510-dispatch-and-standard-interfaces), [Specification 6.5](spec/spec-part-02.md#65-spending-after-migra)). The post-`MIGRA` state is written as a declared test fixture rather than produced by a `MIGRA` transaction.

Accounts with post-quantum fingerprints remain outside ERC-6492 pre-creation sign-in, as stated in [client guidance](client-guidance.md#submitting-creation-native-path-erc-4337-and-erc-6492).
