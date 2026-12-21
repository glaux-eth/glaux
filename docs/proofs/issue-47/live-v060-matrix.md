# PQ-AA compatibility matrix

These read-only probes check EntryPoint support, gas estimates and signature verification. They provide no evidence of mempool admission or on-chain inclusion.

The input files provide self-reported offline evidence, and `evidence_sha256` pins their exact canonical contents without independently verifying RPC state.

Evidence SHA-256: `0e1720df336daeccd0d29a33fe74df325dac720d31fc89f20871a291321719e3`

## ERC-4337 bundlers

LIM-060 requires each reported account and paymaster verification gas limit to be below 500,000. The probe does not identify which P-256 implementation ran.

| Network | Chain ID | Bundler | Probe | EntryPoint v0.7 | UserOp estimate | Verification gas | Paymaster verification gas | LIM-060 | P-256 0x100 | P-256 software fallback |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| Ethereum Sepolia | 11155111 | candide | error | supported | error | untested | untested | untested | untested | untested |
| Ethereum Sepolia | 11155111 | pimlico | pass | supported | estimated | 714172 | 0 | fail | untested | untested |
| Arbitrum Sepolia | 421614 | candide | pass | supported | estimated | 499999 | untested | pass | untested | untested |
| Arbitrum Sepolia | 421614 | pimlico | pass | supported | estimated | 417542 | 0 | pass | untested | untested |
| Base Sepolia | 84532 | candide | pass | supported | estimated | 499999 | untested | pass | untested | untested |
| Base Sepolia | 84532 | pimlico | pass | supported | estimated | 417542 | 0 | pass | untested | untested |
| OP Sepolia | 11155420 | candide | pass | supported | estimated | 499999 | untested | pass | untested | untested |
| OP Sepolia | 11155420 | pimlico | pass | supported | estimated | 417542 | 0 | pass | untested | untested |

## ERC-6492 universal verifier

Only wrapped signatures count toward ERC-6492. The report does not establish who operates the verifier.

| Network | Mode | Validator | Wrapped | Call result | ERC-6492 | Third-party verifier |
| --- | --- | --- | --- | --- | --- | --- |
| Ethereum Sepolia | deployed | untested | untested | untested | untested | untested |
| Ethereum Sepolia | deployless | — | yes | valid | valid | untested |
| Arbitrum Sepolia | deployed | untested | untested | untested | untested | untested |
| Arbitrum Sepolia | deployless | — | yes | valid | valid | untested |
| Base Sepolia | deployed | untested | untested | untested | untested | untested |
| Base Sepolia | deployless | — | yes | valid | valid | untested |
| OP Sepolia | deployed | untested | untested | untested | untested | untested |
| OP Sepolia | deployless | — | yes | valid | valid | untested |

## Post-quantum signatures

The size check compares the signature against 8,192 B (inclusive). ERC-7562 also requires the entire packed UserOp to fit. The report omits signature sizes and schemes, so gas estimates cannot establish scheme-specific compliance.

| Network | Bundler | Scheme | Signature bytes | Size check | LIM-060 |
| --- | --- | --- | --- | --- | --- |
| Ethereum Sepolia | candide | SLH-DSA | untested | untested | untested |
| Ethereum Sepolia | candide | STARK | untested | untested | untested |
| Ethereum Sepolia | pimlico | SLH-DSA | untested | untested | untested |
| Ethereum Sepolia | pimlico | STARK | untested | untested | untested |
| Arbitrum Sepolia | candide | SLH-DSA | untested | untested | untested |
| Arbitrum Sepolia | candide | STARK | untested | untested | untested |
| Arbitrum Sepolia | pimlico | SLH-DSA | untested | untested | untested |
| Arbitrum Sepolia | pimlico | STARK | untested | untested | untested |
| Base Sepolia | candide | SLH-DSA | untested | untested | untested |
| Base Sepolia | candide | STARK | untested | untested | untested |
| Base Sepolia | pimlico | SLH-DSA | untested | untested | untested |
| Base Sepolia | pimlico | STARK | untested | untested | untested |
| OP Sepolia | candide | SLH-DSA | untested | untested | untested |
| OP Sepolia | candide | STARK | untested | untested | untested |
| OP Sepolia | pimlico | SLH-DSA | untested | untested | untested |
| OP Sepolia | pimlico | STARK | untested | untested | untested |

Network results exclude probes without a chain ID (0), probes outside the four networks (0) and unassigned verifier probes that stopped before eth_call (0).
