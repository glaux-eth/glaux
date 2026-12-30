# Licences

This page lists the licences of the contract source, vendored Solidity dependencies, test material, and build tooling. The opt-in `src/modules/` contracts are MIT-licensed. The TypeScript SDK is MIT-licensed and uses the MIT-licensed `@noble/hashes` and `@noble/curves` at runtime. [SDK](sdk.md)

## Contract source

All glaux contract source files in `src/` are licensed under the MIT licence ([Specification §1.2](spec/spec-part-01.md#12-requirements)). Every contract source file carries an MIT SPDX identifier. The repository [licence](../LICENSE) and [attribution notices](../NOTICE) carry the 2026 copyright notice.

glaux contract sources import only other glaux contract sources. `scripts/tools/check_licences.py` checks that every Solidity import under `src/` resolves within `src/`. The ERC-4337 wire format is declared in glaux's MIT-licensed `src/interfaces/PackedUserOperation.sol`. `src/modules/GlauxPqAccountFactsLens.sol` (and its TypeScript companion `sdk/src/pqAccountFacts.ts`) implements the `IPostQuantumAccount` introspection interface proposed in `ethereum/ERCs` PR #2327 (`CC0-1.0`) and credits the `stealth-receive` account-facts reader by Sirius (`@siriusthemaster`).

By project policy, MIT, Apache, BSD, and ISC are the default allowed licences for dependencies ([Specification §1.2](spec/spec-part-01.md#12-requirements)). With the installed toolchain, the source-only build runs offline using only `src/`. The committed release checkout contains the vendored libraries listed below. CI fetches and verifies the pinned `account-abstraction` test dependency before running the full Solidity build and tests offline. See [BUILDING.md](../BUILDING.md).

The [Plonky3 contributors](https://github.com/Plonky3/Plonky3/blob/4faefa94a1b58c5693e7f1151034e23cd1d4cec6/goldilocks/src/poseidon2.rs)
supply the width-8 Goldilocks Poseidon2 constants, diagonal and known-answer
vector under MIT or Apache-2.0. The [Python generator](../scripts/stark/poseidon2_goldilocks.py)
interpolates the 688-byte coefficient table embedded in
[`Poseidon2DeepFriBatchVerifier.sol`](../src/modules/Poseidon2DeepFriBatchVerifier.sol).

## Solidity dependencies

| Dependency | Version | Licence | Scope | Role |
|---|---|---|---|---|
| `p256-verifier` | Vendored | MIT | Tests and required core deployment | Compiled with `solc 0.8.21` for tests and deployed as `P256SoftVerifier` (`F`), required by the core constructors, the deterministic software fallback where the P-256 precompile at `0x100` is unavailable ([Specification §5.1](spec/spec-part-02.md#51-components-and-addresses)). |
| `forge-std` | Vendored | MIT or Apache-2.0 | Tests and scripts only | Standard library for tests and scripts. |
| `openzeppelin-contracts` | `v5.0.2` | MIT | Tests only | Test-only dependency through `account-abstraction` and direct imports in [`SafeEoaAnnualMatrix.t.sol`](../test/comparison/SafeEoaAnnualMatrix.t.sol) and [`PqSpendUsdMatrix.t.sol`](../test/gas/PqSpendUsdMatrix.t.sol). The release copy omits the upstream `audits/` directory. See the [vendoring inventory](../lib/VENDORED.md#local-modification). |
| `account-abstraction` | `v0.7.0` | GPL-3.0 at package root; files used by the tests carry `GPL-3.0`, `GPL-3.0-only`, and `LGPL-3.0-only` identifiers | Tests only | Excluded from the committed release tree. CI fetches and verifies the pinned commit and Git tree for tests that exercise the ERC-4337 EntryPoint and paymaster. |

## Test-only material and exceptions

**EIP-7851 detector vectors.** The Solidity and SDK tests share an unmodified copy of [`detector-cases.json`](../test/vectors/eip7851/detector-cases.json) from [ethereum/EIPs#12921](https://github.com/ethereum/EIPs/pull/12921), commit [`52f7497d`](https://github.com/ethereum/EIPs/commit/52f7497d), under `CC0-1.0`.

**Ethereum execution headers.** The [header fixtures](../test/vectors/l1-headers/) are reconstructed from public Ethereum Mainnet and Sepolia block data and checked against the published block hashes. [Header provenance](evidence.md#l1l2-keystore-oracles)

Two test-only items are recorded as exceptions outside the default dependency licence set:

- **NIST ACVP test vectors.** The [fixture inventory](../test/vectors/acvp/README.md) records the NIST provenance and FIPS 205 modes (`keyGen`, `sigGen` and `sigVer`) used to test SLH-DSA-SHA2-128s. [Specification §11.3-bis](spec/spec-part-04.md#113-bis-reserve-and-wrapper-qualification)
- **Unlicense file in `account-abstraction`.** A file carrying an Unlicense notice inside the pinned `account-abstraction` test dependency.

In addition, `account-abstraction` itself (`GPL-3.0`, `GPL-3.0-only`, and `LGPL-3.0-only`) is restricted to test execution and does not enter deployed glaux contracts.

## Tooling and build dependencies

The documented offline workflow uses Python 3.12 tooling and external Solidity compilers. None of these packages is deployed on chain.

### Adapted MIT SDK guards

`sdk/src/preflightGuards.ts` and `sdk/src/sponsoredSweep.ts` adapt preflight address-poisoning checks, safe-destination checks, EIP-7702 delegate pinning, post-sweep state verification, and sponsored ERC-4337 sweep planning patterns from MIT-licensed repositories (`erc8441-ts`, Copyright (c) 2026 SiriusTheMaster; `ephemeral-client`, Copyright (c) 2026 ephemeral; and `7702-receive`, Copyright (c) 2026 Sirius). The adapted files retain MIT licensing and carry explicit attribution headers and [NOTICE](../NOTICE) entries.

### Declared Python dependencies

| Package | Licence |
|---|---|
| `eth-account`, `web3`, `eth-abi`, `eth-utils`, `pytest`, `ruff` | MIT |
| `cryptography` | Apache-2.0 or BSD-3-Clause |

### Additional Python tooling dependencies

The Python tooling inventory also records the following licences:

| Package | Licence |
|---|---|
| `certifi` | MPL-2.0 |
| `typing-extensions`, `bitarray`, `aiohappyeyeballs` | PSF-2.0 |
| `regex` | Apache-2.0 and CNRI-Python |
| `pycryptodome` | BSD and Public Domain metadata |
| `cffi` | MIT-0 |

### External Solidity compilers

The external Solidity compilers (`solc 0.8.28` for the glaux contracts and `solc 0.8.21` for the vendored `p256-verifier`) are licensed under GPL-3.0.

## Patents

No patent review has been performed; this is not legal advice.
