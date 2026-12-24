# Device testing

## Purpose and verification status

The Glaux Device Compatibility Kit collects field evidence for the device qualification work in [Issue #26](https://github.com/glaux-eth/glaux/issues/26). It tests WebAuthn P-256 (`P256_WEBAUTHN`, kind 2) and readable, chainless EIP-712 secp256k1 (`SECP256K1_EIP712`, kind 4) using fixed, non-spendable diagnostic vectors. Use no real funds. See the [public roadmap](milestones.md#open-items-after-v010) and [key types and signing rules](client-guidance.md#key-types-and-signing-rules).

| Status | Evidence required |
| --- | --- |
| `untested` | No qualifying bundle has been accepted for the specific configuration. Failed runs, local observations, software fixtures and bundles missing a required proof leave the status here. |
| `community-verified` | A community tester runs the probe on the physical device and posts the exported qualification record or probe report with the setup and observations below. The project reviewer runs `scripts/tools/verify_device_probe.py` offline against the submitted bundle, checks exit `0` and the required `VERIFIED` lines, and links the report from the matrix. |
| `founder-verified` | The project founder runs or repeats the probe on the physical device and publishes the resulting JSON, setup, observations and offline verifier output. The same exit `0` and `VERIFIED` requirements apply. Rerunning the verifier against a community bundle alone leaves it `community-verified`. |

Every qualifying bundle must contain zero private key material. For a WebAuthn row require `WebAuthn: VERIFIED`. For a hardware wallet row require both `GlauxConfigVote: VERIFIED` and `GlauxSpendVote: VERIFIED` in the same bundle, from the same unfunded test account, with display and blind-signing observations for both votes. For the RP ID row require a verified WebAuthn baseline and the same-credential comparison described below. An exit code of `0` can cover a partial report, so check the individual lines for the row.

Apply the status only to the tested device, OS, browser, authenticator or wallet setup, and credential mode where known. The offline verifier checks signatures over the diagnostic vectors. Device details, key storage, sync, prompt counts, wallet display and RP ID survival are tester observations. The probe requests WebAuthn attestation `none`, so a valid assertion alone establishes no particular hardware backing.

## Hardware qualification matrix

Choose a configuration below and report its product names and versions. All rows start `untested`.

| Device or check | What to exercise and record | Status |
| --- | --- | --- |
| Apple macOS, Safari, Touch ID | Select the built-in Touch ID authenticator for WebAuthn P-256. Record the Mac model, prompts and any independently established Secure Enclave backing. | `untested` |
| Apple macOS, Chrome, Touch ID | Repeat in Chrome. Record the actual passkey provider selected and any independently established Secure Enclave backing. | `untested` |
| Apple iOS, Safari, passkeys | Use the platform passkey flow. Record any independently established Secure Enclave backing and whether iCloud Keychain sync was enabled. To check sync on a second device, use the same-credential procedure below and keep the RP ID pinned. | `untested` |
| Android, Chrome, Credential Manager | Record the credential provider and the biometric or PIN prompts. Record StrongBox or trusted execution environment (TEE) P-256 backing only if independently established for the credential. | `untested` |
| YubiKey 5, FIDO2 security key | Choose the roaming authenticator and record firmware, transport and PIN or touch prompts. Compare resident (discoverable) and non-resident credentials where independently established. The probe requests `residentKey: "preferred"` and uses `allowCredentials` with the credential ID, so it cannot force both modes or establish discoverability. | `untested` |
| Ledger hardware wallet | Use a browser wallet provider connected to the Ledger test account. Sign both EIP-712 secp256k1 votes and record the model, firmware, wallet software, fields shown on the device and whether blind signing was required. | `untested` |
| Trezor hardware wallet | Use a browser wallet provider connected to the Trezor test account. Sign both EIP-712 secp256k1 votes and record the model, firmware, wallet software, fields shown on the device and whether blind signing was required. | `untested` |
| RP ID and domain survival | Compare assertions for the same credential at the original origin and RP ID, after an origin change with the RP ID pinned, and with a changed RP ID. Record the outcome with the original app or domain unavailable if tested. | `untested` |

## Local verification protocol

1. **Serve the probe.** From the repository root, run the following command and open [the local probe](http://localhost:8000/device-probe/) on the device running the server.

   ```sh
   python3 -m http.server 8000 --bind 127.0.0.1 --directory docs
   ```

   Use `localhost` in the browser URL. For a separate phone, open the [HTTPS GitHub Pages probe](https://glaux-eth.github.io/glaux/device-probe/) if published. The probe can export WebAuthn proof at `http://localhost` or `https://localhost` (with or without a port), and at `https://glaux-eth.github.io`. The browser must provide a secure context for WebAuthn. See the [probe README](device-probe/README.md).

2. **Run WebAuthn for a passkey or security-key row.** Select **Create test passkey** and choose the authenticator under test. In the same page, select **Sign test challenge**. Count the biometric or PIN prompts across both steps and enter the total. The probe checks the exact Glaux `clientDataJSON` framing, a P-256 assertion and both User Presence (UP) and User Verification (UV). It may verify locally and omit the proof for privacy, for example when it encounters a private origin or authenticator extensions. Leave the wallet panel unused if it is outside your test.

3. **Run both votes for a wallet row.** Connect the hardware wallet through a browser wallet that supplies an EIP-1193 provider and supports `eth_signTypedData_v4`. Select a dedicated, unfunded throwaway account on the hardware wallet. Confirm **I am using an unfunded throwaway test account**, select **Connect test account**, and check the returned address. Alternatively, authorize the page in the wallet and enter only that test account's public address. Never enter a seed phrase or private key. Before signing, enable **Include the throwaway test signer address and signatures in my report for offline recovery**. Both are omitted by default and identify the test account when included.

   Select **Sign configuration vote** and **Sign spend vote** separately. Approve only the probe's two typed-data requests for `0x1111111111111111111111111111111111111111`. Both votes use an invalid voter index and the spend vector is expired. Approve no transaction. The domain omits `chainId`. The spend message contains its own `chainId` field.

   Where the wallet exposes a blind-signing setting, try with it off first. Record whether each vote was accepted, which fields appeared on the hardware display, whether you saw only a hash or a blind-signing warning, and whether enabling the setting was required. If you retry with it enabled, use only the same throwaway account and diagnostic votes, save the failed run before retrying, and restore the setting afterward. Record per-vote differences in the report notes. Fill in **Human-readable display**, **Blind signing required** and the total **Wallet confirmations** across both votes. Use **Unrecorded** when you could not determine a display or blind-signing result. Leave WebAuthn unused if it is outside your test.

4. **Export the report.** Fill in **Operating system**, **Browser** and **Device model** with product names and versions. The probe blanks fields with unsupported characters or values resembling key material. Confirm the fields and check **Report preview** for private information, then select **Download JSON** or **Copy JSON**. Save the original export as `glaux-device-probe.json`. Wallet error text stays on the page. Copy only redacted error details into the issue notes. Keep the signed proof fields intact.

5. **Verify offline.** Use a Python environment with the pinned dependencies from `scripts/requirements.lock` already installed. See the [build instructions](../BUILDING.md). From the repository root, run the following, substituting the path to your export if needed. The report path is positional.

   ```sh
   python3 -m scripts.tools.verify_device_probe glaux-device-probe.json
   printf 'Exit code: %s\n' "$?"
   ```

   The verifier checks the WebAuthn assertion or recovers the declared test signer from each supplied EIP-712 proof and checks its EIP-2098 compact encoding. It prints a line for `WebAuthn`, `GlauxConfigVote` and `GlauxSpendVote` when the report and supplied proofs pass validation. Exit `0` means at least one proof verified and no probe reported `FAIL`. Exit `1` means a diagnostic or proof failed, or there was no offline proof. Exit `2` means invalid input. `PASS reported, proof omitted` is an observation. `NOT_RUN` means the diagnostic was skipped or did not reach signing.

### RP ID and domain survival

The probe leaves the RP ID implicit, uses the page hostname as the expected RP ID when exporting, and retains the credential ID and public key only in the current page. For the baseline, create the test passkey, sign twice in the same page with the same credential, and export a bundle that gives `WebAuthn: VERIFIED`. A different localhost port changes the origin while the hostname remains `localhost`. Moving from localhost to the hosted page changes both. Loading either page starts with no credential ID in memory, so a fresh probe run measures a new registration.

For a same-credential comparison, use a separate test WebAuthn client that can retain the diagnostic credential ID and public key in private test storage. Use that ID in `allowCredentials` and require user verification for each request. First repeat the assertion with the original origin and RP ID. Then change the origin while keeping the RP ID pinned, for example by changing the port while using `localhost` as the RP ID. Finally try the same credential ID under a different RP ID valid for the new test origin. Check any returned assertion against the saved public key. Record success, failure or skip for each request, along with the setup. For a roaming key, a separate CTAP check can use the original RP ID after removing access to the original app and domain. The stock probe has no credential import, RP ID override or CTAP path.

Keep credential handles private and identify them in notes with local labels. Browser and authenticator rules govern whether the credential can be invoked. Glaux checks the signature over `authenticatorData` and the reconstructed `clientDataJSON` and requires UP and UV. The contract does not inspect `rpIdHash` or `signCount`. A verified bundle therefore establishes the baseline assertion, while the comparison records whether the same credential could be invoked in each context. Use a WebAuthn credential and RP ID dedicated to glaux, and test exit signers without depending on the original app or a single relying-party domain. [Client guidance](client-guidance.md#custody-profiles) · [Credential and RP ID portability](evidence.md#verification-matrix)

## Qualification records

A qualification record (`glaux-device-qualification/1`) wraps the `glaux-device-probe/1` report with the device profile, so that one file supplies both the proofs and the matrix row. To export one, choose a **Device class**, fill in the device details, the prompt counts and the **RP ID survival check** result, then select **Export Qualification Record (JSON)**.

| Field | Content |
| --- | --- |
| `status` | `untested` as exported. A reviewer selects the matrix row status using the evidence described above. |
| `device_class` | `iphone-secure-enclave`, `macos-secure-enclave`, `android-strongbox`, `yubikey-fido2`, `ledger-eip712`, `trezor-eip712` or `other`. The class is a tester declaration and does not establish hardware backing. |
| `firmware` | Firmware or wallet version. Required for YubiKey, Ledger and Trezor. |
| `rp_id_survival` | `PASS`, `FAIL` or `NOT_RUN` for the [RP ID comparison](#rp-id-and-domain-survival). Use `NOT_APPLICABLE` for hardware wallets and other devices with no RP ID. `PASS` and `FAIL` need a passing WebAuthn baseline. A verified row with either observation requires proof of that baseline. |
| `prompt_count` | Sum of the two recorded counts, at least `1`. |
| `results` | `webauthn_p256` and `eip712_chainless`, matching the embedded report. Passkey and security-key classes need a `webauthn_p256` result. Hardware wallet classes need an `eip712_chainless` result, which takes both votes. `other` needs either. |
| `probe` | The embedded report, with the same opt-in rules for wallet proofs. WebAuthn proofs must use the page’s public export format, with an allowed origin, only the standard client data fields the probe exports, and no authenticator extensions or attested credential data. |

Device text is limited to ASCII letters, digits, spaces and `. , + ( ) _ -`. The verifier rejects private key, seed and credential fields, local file paths, and common key or token patterns in device text. Review the export for personal details before posting.

Verify a record, then render its matrix row:

```sh
python3 -m scripts.tools.verify_device_probe glaux-device-qualification.json
python3 -m scripts.tools.verify_device_probe glaux-device-qualification.json --render-matrix-row
```

The row states `untested` unless the reviewer adds `--status community-verified` or `--status founder-verified`. The submitted `status` field never sets the row status. A verified status requires no failed probe, plus a verified WebAuthn proof for a passkey or security key, or both verified votes from one test account with display and blind-signing observations for a hardware wallet. For `other`, either kind of evidence applies. With `--render-matrix-row`, exit `0` means the record is valid and the row was printed, including an `untested` row for a failed run. Exit `1` means a proof or the requested status failed verification, and exit `2` means invalid input. Add the report link when pasting a verified row.

## Submit a community test report

Post the completed template in [Issue #26](https://github.com/glaux-eth/glaux/issues/26). Attach the exported JSON or paste it in a fenced `json` block. Failed and partial runs are welcome. Never paste seed phrases or private keys. Review the export, notes and errors for private origins, credential handles, serial numbers and personal account details. For wallet proofs, share only the opted-in throwaway test signer address and signatures.

```text
Matrix row and test date:
Probe revision:
Device model and authenticator or wallet firmware:
OS and version:
Browser and version:
Authenticator attachment (platform / cross-platform / unknown / not applicable):
Authenticator or passkey provider, transport and credential mode (if known):
Wallet provider and version (if applicable):
WebAuthn result and prompt count (creation / assertion / total):
Credential backing or sync observations (how checked, or not checked):
Configuration vote result and fields shown on device:
Spend vote result and fields shown on device:
Blind signing required (per vote) and total wallet confirmations:
RP ID notes (test origin and RP ID, pinned vs changed, same credential outcome):
Original app or domain unavailable (how tested and outcome, or not run):
Redacted errors or steps to reproduce:
JSON bundle (attachment or fenced JSON):
verify_device_probe.py output (stdout, stderr and exit code):
Redaction check (no seed phrases, private keys or personal account details):
```
