"""Regression tests for the browser probe and its public qualification profile."""

import json
import shutil
import subprocess
from html.parser import HTMLParser
from pathlib import Path

import pytest
from cryptography.hazmat.primitives.asymmetric import utils

from scripts.tools import verify_device_probe as probe
from scripts.tools.tests.test_verify_device_probe import (
    FIELDS,
    PREFIX,
    VECTORS,
    passkey_record,  # noqa: F401 - pytest fixture
    report,  # noqa: F401 - dependency of passkey_record
    wallet_proof,
    webauthn_proof,
)

PAGE = Path(__file__).resolve().parents[2] / "docs/device-probe/index.html"
ORIGIN = "http://localhost:8000"


class _InlineScriptParser(HTMLParser):
    def __init__(self) -> None:
        super().__init__()
        self.script: str | None = None
        self._in_script = False

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        if tag == "script" and self.script is None and "src" not in dict(attrs):
            self.script = ""
            self._in_script = True

    def handle_data(self, data: str) -> None:
        if self._in_script and self.script is not None:
            self.script += data

    def handle_endtag(self, tag: str) -> None:
        if tag == "script":
            self._in_script = False


@pytest.mark.parametrize(("fields", "flags"), [
    (FIELDS.replace("false", "true"), 0x05),
    (FIELDS + f',"topOrigin":"{ORIGIN}"', 0x05),
    (FIELDS.replace(":8000", ":65536"), 0x05),
    (FIELDS.replace(":8000", ":08000"), 0x05),
    (FIELDS.replace(":8000", ":80"), 0x05),
    (FIELDS, 0x15),  # Backup state without backup eligibility.
])
def test_qualification_rejects_non_browser_assertion_profile(passkey_record, fields, flags):  # noqa: F811
    passkey_record["probe"]["webauthn"]["proof"] = webauthn_proof(fields=fields, flags=flags)
    with pytest.raises(ValueError, match="(?i)shareable"):
        probe.verify_qualification(passkey_record)


@pytest.fixture(scope="module")
def run_page():
    node = shutil.which("node")
    if node is None:
        pytest.skip("Node.js is required for the browser probe tests")
    parser = _InlineScriptParser()
    parser.feed(PAGE.read_text(encoding="utf-8"))
    parser.close()
    script = parser.script
    assert script, "Browser probe page is missing its inline script"

    def run(body, payload):
        setup = """
          const crypto = require("node:crypto").webcrypto;
          const input = JSON.parse(require("node:fs").readFileSync(0, "utf8"));
          const location = new URL("http://localhost:8000/device-probe/");
          const window = {isSecureContext: true, PublicKeyCredential: class {}};
          const navigator = {credentials: {}};
          const elements = new Map();
          const document = {
            getElementById(id) {
              if (!elements.has(id)) elements.set(id, {
                get value() { return this.rawValue ?? ""; },
                set value(value) { this.rawValue = value; },
                get valueAsNumber() { return this.value === "" ? NaN : Number(this.value); },
                dataset: {}, listeners: new Map(),
                addEventListener(event, callback) { this.listeners.set(event, callback); },
                append() {}
              });
              return elements.get(id);
            },
            createElement() { return {}; }
          };
          const click = (id) => document.getElementById(id).listeners.get("click")();
          const readReport = () => JSON.parse(document.getElementById("report").value);
        """
        result = subprocess.run(
            [node, "-e", setup + script + "\n(async () => {" + body + "})().catch(error => {"
             "console.error(error); process.exitCode = 1; });"],
            input=json.dumps(payload),
            capture_output=True,
            text=True,
            timeout=10,
            check=False,
        )
        assert result.returncode == 0, result.stderr
        return json.loads(result.stdout)

    return run


@pytest.mark.parametrize(("fields", "flags", "rp_id", "expected"), [
    (FIELDS, 0x05, "localhost", "PASS"),
    (FIELDS, 0x1D, "localhost", "PASS"),
    (FIELDS.split(",")[0], 0x05, "localhost", "PASS"),
    (FIELDS.replace("localhost", "example.test"), 0x05, "localhost", "FAIL"),
    (FIELDS.replace("false", "true"), 0x05, "localhost", "FAIL"),
    (FIELDS + f',"topOrigin":"{ORIGIN}"', 0x05, "localhost", "FAIL"),
    (FIELDS + ",broken", 0x05, "localhost", "FAIL"),
    (FIELDS, 0x05, "example.test", "FAIL"),
    (FIELDS, 0x15, "localhost", "FAIL"),
    (FIELDS, 0x45, "localhost", "FAIL"),
    (FIELDS, 0x85, "localhost", "FAIL"),
    (FIELDS, 0x01, "localhost", "FAIL"),
])
def test_browser_validates_webauthn_assertion_context(run_page, fields, flags, rp_id, expected):
    proof = webauthn_proof(fields=fields, flags=flags, rp_id=rp_id, high_s=True)
    raw = bytes.fromhex(proof["signature"][2:])
    der = utils.encode_dss_signature(int.from_bytes(raw[:32], "big"), int.from_bytes(raw[32:], "big"))
    result = run_page("""
        const id = Uint8Array.of(42);
        const point = Buffer.from("04" + input.proof.public_key.slice(2), "hex");
        const key = await crypto.subtle.importKey("raw", point, p256, true, ["verify"]);
        const spki = await crypto.subtle.exportKey("spki", key);
        navigator.credentials.create = async () => ({rawId: id, response: {getPublicKey: () => spki}});
        navigator.credentials.get = async () => ({rawId: id, response: {
          authenticatorData: fromHex(input.proof.authenticatorData),
          clientDataJSON: new TextEncoder().encode(input.clientData),
          signature: Buffer.from(input.der, "hex")
        }});
        await click("create");
        await click("assert");
        console.log(JSON.stringify(readReport()));
    """, {"proof": proof, "clientData": PREFIX.decode() + fields + "}", "der": der.hex()})
    assert result["webauthn"]["status"] == expected
    if expected == "PASS":
        assert probe.verify_report(result, shareable_proofs=True)[0] == ("WebAuthn", "VERIFIED")
    else:
        assert "proof" not in result["webauthn"]


@pytest.mark.parametrize(("device_class", "attachment"), [
    ("yubikey-fido2", "cross-platform"),
    ("android-strongbox", "platform"),
    ("macos-secure-enclave", "platform"),
    ("iphone-secure-enclave", "platform"),
    ("other", None),
    ("", None),
])
def test_browser_requests_authenticator_attachment_and_reuses_transports(run_page, device_class, attachment):
    key = webauthn_proof()["public_key"]
    result = run_page("""
        document.getElementById("device-class").value = input.deviceClass;
        const point = Buffer.from("04" + input.key.slice(2), "hex");
        const key = await crypto.subtle.importKey("raw", point, p256, true, ["verify"]);
        const spki = await crypto.subtle.exportKey("spki", key);
        let selection, descriptor;
        navigator.credentials.create = async ({publicKey}) => {
          selection = publicKey.authenticatorSelection;
          return {rawId: Uint8Array.of(42), response: {
            getPublicKey: () => spki, getTransports: () => ["usb", "nfc"]
          }};
        };
        navigator.credentials.get = async ({publicKey}) => { descriptor = publicKey.allowCredentials[0]; };
        await click("create");
        await click("assert");
        console.log(JSON.stringify({
          attachment: selection.authenticatorAttachment ?? null, transports: descriptor.transports ?? null
        }));
    """, {"key": key, "deviceClass": device_class})
    assert result == {"attachment": attachment, "transports": ["usb", "nfc"]}


@pytest.mark.parametrize(("variation", "expected"), [
    ("valid", "NOT_RUN"),  # Registration succeeded. No assertion has been requested yet.
    ("kty", "FAIL"),
    ("alg", "FAIL"),
    ("curve", "FAIL"),
    ("short-x", "FAIL"),
    ("off-curve-y", "FAIL"),
])
def test_browser_validates_cose_fallback_key(run_page, variation, expected):
    status = run_page("""
        const [x, y] = input.key.slice(2).match(/.{64}/g).map(word => Buffer.from(word, "hex"));
        const field = (byte, invalid) => input.variation === invalid ? byte + 1 : byte;
        const coordX = input.variation === "short-x" ? x.subarray(1) : x;
        const coordY = input.variation === "off-curve-y" ? Buffer.alloc(32, 255) : y;
        const cose = Buffer.concat([
          Buffer.from([0xa5, 1, field(2, "kty"), 3, field(0x26, "alg"), 0x20, field(1, "curve"),
            0x21, 0x58, coordX.length]), coordX,
          Buffer.from([0x22, 0x58, coordY.length]), coordY
        ]);
        const header = Buffer.alloc(56);
        header[32] = 0x45;
        header[54] = 1;
        header[55] = 42;
        const attestationObject = Buffer.concat([
          Buffer.from([0xa1, 0x68]), Buffer.from("authData"),
          Buffer.from([0x58, header.length + cose.length]), header, cose
        ]);
        navigator.credentials.create = async () => ({rawId: Uint8Array.of(42), response: {attestationObject}});
        await click("create");
        console.log(JSON.stringify(readReport().webauthn.status));
    """, {"key": webauthn_proof()["public_key"], "variation": variation})
    assert status == expected


@pytest.mark.parametrize("change", ["input", "connect"])
def test_browser_discards_wallet_results_when_test_account_changes(run_page, change):
    proof = wallet_proof(bytes.fromhex(VECTORS["GlauxConfigVote"]))
    result = run_page("""
        const assert = require("node:assert/strict");
        const newAddress = "0x" + "12".repeat(20);
        document.getElementById("throwaway").checked = true;
        document.getElementById("include-wallet-proof").checked = true;
        const address = document.getElementById("test-address");
        address.value = input.proof.test_signer_address;
        window.ethereum = {async request({method, params}) {
          if (method === "eth_requestAccounts") return [newAddress];
          assert.equal(method, "eth_signTypedData_v4");
          assert.equal(params[0], address.value);
          const typed = JSON.parse(params[1]);
          assert.equal(typed.primaryType, "GlauxConfigVote");
          assert.equal(Object.hasOwn(typed.domain, "chainId"), false);
          return input.proof.signature;
        }};
        await click("config-sign");
        assert.equal(readReport().eip712.votes.GlauxConfigVote.status, "PASS");
        document.getElementById("wallet-count").value = "1";
        document.getElementById("display").value = "yes";
        document.getElementById("blind").value = "no";
        if (input.change === "input") {
          address.value = newAddress;
          address.listeners.get("input")?.();
        } else {
          await click("connect");
        }
        console.log(JSON.stringify(readReport().eip712));
    """, {"proof": proof, "change": change})
    assert [vote["status"] for vote in result["votes"].values()] == ["NOT_RUN", "NOT_RUN"]
    assert all("proof" not in vote for vote in result["votes"].values())
    assert result["confirmation_count"] is None
    assert result["human_readable_display"] is result["blind_signing_required"] is None
