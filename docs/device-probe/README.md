# Glaux Device Compatibility Kit

The kit tests WebAuthn P-256 and readable, chainless EIP-712 with fixed non-spendable diagnostic vectors. Use an unfunded throwaway wallet account. Approve only the two typed-data requests shown by the probe.

## Run the probe

From the repository root, serve the page on localhost:

```sh
python3 -m http.server 8000 --bind 127.0.0.1 --directory docs
```

Open [the local probe](http://localhost:8000/device-probe/) on the same device that runs the server. Browsers treat localhost as a secure context for WebAuthn. For an iPhone or other separate device, open the HTTPS GitHub Pages site when published. If Pages serves the repository’s `/docs` directory, the page is at [the project’s GitHub Pages URL](https://glaux-eth.github.io/glaux/device-probe/). [Secure contexts](https://developer.mozilla.org/en-US/docs/Web/Security/Defenses/Secure_Contexts)

1. Select **Create test passkey**, then **Sign test challenge**. Count the biometric or PIN prompts across both steps. The new passkey may persist in the authenticator, where you can delete it after testing.
2. Select your unfunded throwaway test account in the wallet, confirm the throwaway checkbox, and select **Connect test account** (or authorize the page in your wallet and enter that account’s address). Sign the configuration and spend votes separately. Record whether the wallet displayed readable fields, required blind signing, and how many confirmations appeared across both votes. If the wallet rejects a request, its exact error appears below that vote.
3. Enter the OS, browser, and device model using product names and versions. Review the report and use **Copy JSON** or **Download JSON**.

## Share a report

Paste the JSON in a fenced code block or attach the downloaded file to [Issue #26](https://github.com/glaux-eth/glaux/issues/26). Include failed probes too. If you describe a wallet error, remove any account details from the text before posting.

The default report excludes wallet signatures and signer addresses. To enable offline wallet verification, turn on **Include the throwaway test signer address and signatures in my report** before signing. These signatures reveal the test account. The WebAuthn report includes a fresh test public key and assertion proof when the signed fields and origin are safe to share. Private origins and authenticator extensions can limit export to the local result.

For the hardware matrix, choose a **Device class**, record the **RP ID survival check** result and select **Export Qualification Record (JSON)**. The export sets the status to `untested`. The [qualification record rules](../device-testing.md#qualification-records) describe the public WebAuthn proof format and how a reviewer renders a matrix row.

## Verify offline

From the repository root, use a Python environment with the pinned dependencies from `scripts/requirements.lock` installed:

```sh
python3 -m scripts.tools.verify_device_probe glaux-device-probe.json
```

The verifier prints a result for each vector. Exit code `0` means at least one proof verified and all supplied proofs passed. Exit code `1` means a diagnostic failed, a proof failed, or the report contained no offline proof. Exit code `2` means the input was invalid. A reported pass with omitted proof is an observation.

For the verification rules, see the [key and signature guide](../keys-and-signatures.md).
