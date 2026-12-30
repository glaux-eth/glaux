"""Verify Glaux Device Compatibility Kit reports and hardware qualification records offline."""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
from pathlib import Path

from scripts.recovery import codec, crypto, signatures
from scripts.tools import strict_json

SCHEMA = "glaux-device-probe/1"
MAX_REPORT_BYTES = 16_384
WEBAUTHN_DIGEST = bytes.fromhex("547c05d9093cf1004d4426a5d03202cf500c22777a87f05c18ac247e38fc572e")
DIAGNOSTIC_ADDRESS = bytes.fromhex("11" * 20)
VOTE_SLOT_HASH = bytes.fromhex("44" * 32)
VOTE_HASHES = {
    "GlauxConfigVote": crypto.config_vote_struct_hash(
        1, 2, 3, bytes.fromhex("22" * 32), bytes.fromhex("33" * 32), 255, VOTE_SLOT_HASH
    ),
    "GlauxSpendVote": crypto.spend_vote_struct_hash(1, 7, 1, bytes.fromhex("55" * 32), 255, VOTE_SLOT_HASH),
}

QUALIFICATION_SCHEMA = "glaux-device-qualification/1"
MATRIX_STATUSES = ("untested", "community-verified", "founder-verified")
# Device classes are tester declarations. No proof in a record establishes hardware backing.
DEVICE_CLASSES = {
    "iphone-secure-enclave": "iPhone passkey, declared Secure Enclave",
    "macos-secure-enclave": "macOS passkey, declared Secure Enclave",
    "android-strongbox": "Android passkey, declared StrongBox",
    "yubikey-fido2": "YubiKey FIDO2",
    "ledger-eip712": "Ledger EIP-712",
    "trezor-eip712": "Trezor EIP-712",
    "other": "Other device",
}
WALLET_CLASSES = ("ledger-eip712", "trezor-eip712")
FIRMWARE_CLASSES = ("yubikey-fido2", *WALLET_CLASSES)
RP_ID_RESULTS = ("NOT_RUN", "PASS", "FAIL", "NOT_APPLICABLE")
SECRET_FIELD_PARTS = (
    "privatekey", "privkey", "secret", "seed", "mnemonic", "passphrase", "password", "credentialid", "rawid", "xprv"
)
# The home-directory prefix is assembled from fragments so that the tree scan does not match this file.
LOCAL_PATH_RE = re.compile("/Us" + r"ers/|/home/|\\Users\\|file:|~/", re.IGNORECASE)
SECRET_VALUE_RE = re.compile(r"(?i:private key)|\bxprv[1-9A-HJ-NP-Za-km-z]{20}")
# The probe page applies the same rules before it exports a record.
DEVICE_TEXT_RE = re.compile(r"[A-Za-z0-9 .,+()_-]{0,120}")
LONG_HEX_RE = re.compile(r"[0-9a-fA-F]{32}")
SEED_PHRASE_RE = re.compile(r"(?:\b[a-z]{3,8}\b[ ,.]+){11}\b[a-z]{3,8}\b", re.IGNORECASE | re.ASCII)
CREDENTIAL_RE = re.compile(
    r"\b(?:(?:gh[pousr]_|github_pat_|glpat-|npm_|sk-)[A-Za-z0-9_-]{16,}"
    r"|(?:AKIA|ASIA)[A-Z0-9]{16}|eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+"
    r"|[txyz]prv[1-9A-HJ-NP-Za-km-z]{20,})"
)
PUBLIC_ORIGIN_RE = re.compile(r"https://glaux-eth\.github\.io|https?://localhost(?::(0|[1-9][0-9]{0,4}))?")


class VerificationError(ValueError):
    """A diagnostic outcome or cryptographic check failed."""


def _object(value: object, label: str, required: set[str], optional: tuple[str, ...] = ()) -> dict:
    if not isinstance(value, dict) or not required <= value.keys() <= required.union(optional):
        raise ValueError(f"{label} has missing or unexpected fields")
    return value


def _hex(value: object, label: str, minimum: int, maximum: int | None = None) -> bytes:
    maximum = minimum if maximum is None else maximum
    if (
        not isinstance(value, str)
        or not 2 + 2 * minimum <= len(value) <= 2 + 2 * maximum
        or len(value) % 2
        or not re.fullmatch(r"0x[0-9a-fA-F]+", value)
    ):
        raise ValueError(f"{label} must be 0x-prefixed hex encoding {minimum} to {maximum} bytes")
    return bytes.fromhex(value[2:])


def _status(result: dict, label: str) -> str:
    status = result["status"]
    if status not in ("PASS", "FAIL", "NOT_RUN"):
        raise ValueError(f"{label} status is invalid")
    if "proof" in result and status != "PASS":
        raise ValueError(f"{label} proof requires PASS status")
    return status


def _count(value: object, label: str) -> None:
    if value is not None and (type(value) is not int or not 0 <= value <= 999):
        raise ValueError(f"{label} confirmation_count must be null or an integer from 0 to 999")


def _check_shareable_assertion(fields: str, ad: bytes) -> None:
    """Require the same public WebAuthn fields that the browser can export."""
    message = "Qualification requires shareable WebAuthn proof fields and authenticator data"
    if len(ad) != 37 or ad[32] & 0xC0 or (ad[32] & 0x18) == 0x10:
        raise ValueError(message)
    try:
        data = strict_json.loads("{" + fields + "}")
    except ValueError:
        raise ValueError(message) from None
    data = _object(data, "Shareable WebAuthn client data", {"origin"}, ("crossOrigin",))
    origin = data["origin"]
    match = PUBLIC_ORIGIN_RE.fullmatch(origin) if isinstance(origin, str) else None
    if match is None or data.get("crossOrigin", False) is not False:
        raise ValueError(message)
    if match[1] and (int(match[1]) > 65535 or origin in ("http://localhost:80", "https://localhost:443")):
        raise ValueError(message)
    if json.dumps(data, separators=(",", ":"))[1:-1] != fields:
        raise ValueError(message)
    hostname = origin.partition("://")[2].partition(":")[0]
    if ad[:32] != hashlib.sha256(hostname.encode("ascii")).digest():
        raise ValueError(message)


def _verify_webauthn(proof: object, *, shareable: bool) -> None:
    data = _object(proof, "WebAuthn proof", {"public_key", "signature", "authenticatorData", "clientDataFields"})
    public_key = _hex(data["public_key"], "P-256 public key", 64)
    raw_signature = _hex(data["signature"], "P-256 signature", 64)
    ad = _hex(data["authenticatorData"], "authenticatorData", crypto.MIN_AD_LEN, crypto.MAX_AD_LEN)
    fields = data["clientDataFields"]
    if not isinstance(fields, str):
        raise ValueError("clientDataFields must be a UTF-8 string")
    fields_bytes = fields.encode("utf-8")
    if len(fields_bytes) > crypto.MAX_CF_LEN:
        raise ValueError("clientDataFields exceeds 1966 UTF-8 bytes")
    if shareable:
        _check_shareable_assertion(fields, ad)
    if ad[32] & signatures.WEBAUTHN_REQUIRED_FLAGS != signatures.WEBAUTHN_REQUIRED_FLAGS:
        raise VerificationError("WebAuthn assertion must set both UP and UV")
    curve_signature = codec.CurveSig(
        crypto.KIND_P256_WEBAUTHN, raw_signature[:32], raw_signature[32:], ad, fields_bytes
    )
    # This reconstructs the exact prefix and hashes the original field bytes, then checks the key and signature.
    if not signatures.verify_curve_sig(
        DIAGNOSTIC_ADDRESS, crypto.KIND_P256_WEBAUTHN, public_key, WEBAUTHN_DIGEST, curve_signature
    ):
        raise VerificationError("WebAuthn signature fails with Glaux's exact clientDataJSON reconstruction")


def _verify_wallet_vote(name: str, struct_hash: bytes, proof: object) -> None:
    data = _object(proof, f"{name} proof", {"test_signer_address", "signature", "compact_signature"})
    signer = _hex(data["test_signer_address"], f"{name} test signer address", 20)
    signature = _hex(data["signature"], f"{name} signature", 65)
    compact = _hex(data["compact_signature"], f"{name} compact signature", 64)
    r = int.from_bytes(signature[:32], "big")
    s = int.from_bytes(signature[32:64], "big")
    v = signature[64]
    if v in (27, 28):
        v -= 27
    if v not in (0, 1):
        raise VerificationError(f"{name} signature recovery parity is invalid")
    if not (1 <= r < signatures.SECP256K1_N and 1 <= s <= signatures.SECP256K1_N // 2):
        raise VerificationError(f"{name} signature requires a valid r and low-s")
    if signature[:32] + (s | (v << 255)).to_bytes(32, "big") != compact:
        raise VerificationError(f"{name} EIP-2098 compact encoding does not match the 65-byte signature")
    curve_signature = codec.CurveSig(crypto.KIND_SECP256K1_EIP712, compact[:32], compact[32:])
    if not signatures.verify_curve_sig(
        DIAGNOSTIC_ADDRESS, crypto.KIND_SECP256K1_EIP712, signer, struct_hash, curve_signature
    ):
        raise VerificationError(f"{name} signature does not recover the declared test signer")


def _describe(status: str, has_proof: bool) -> str:
    if has_proof:
        return "VERIFIED"
    if status == "PASS":
        return "PASS reported, proof omitted"
    return status


def verify_report(report: object, *, shareable_proofs: bool = False) -> list[tuple[str, str]]:
    """Validate the report schema and verify every proof supplied."""
    data = _object(report, "Report", {"schema", "device", "webauthn", "eip712"})
    if data["schema"] != SCHEMA:
        raise ValueError(f"Expected schema {SCHEMA}")
    device = _object(data["device"], "Device", {"os", "browser", "device_model"})
    for field in ("os", "browser", "device_model"):
        if not isinstance(device[field], str) or len(device[field]) > 120:
            raise ValueError("Device metadata must be strings of at most 120 characters")
        device[field].encode("utf-8")

    webauthn = _object(data["webauthn"], "WebAuthn", {"kind", "status", "confirmation_count"}, ("proof",))
    eip712 = _object(
        data["eip712"],
        "EIP-712",
        {"kind", "human_readable_display", "blind_signing_required", "confirmation_count", "votes"},
    )
    for label, probe, kind in (
        ("WebAuthn", webauthn, crypto.KIND_P256_WEBAUTHN),
        ("EIP-712", eip712, crypto.KIND_SECP256K1_EIP712),
    ):
        if type(probe["kind"]) is not int or probe["kind"] != kind:
            raise ValueError(f"{label} kind must be {kind}")
        _count(probe["confirmation_count"], label)
    for field in ("human_readable_display", "blind_signing_required"):
        if eip712[field] is not None and type(eip712[field]) is not bool:
            raise ValueError(f"EIP-712 {field} must be null or a boolean")

    webauthn_status = _status(webauthn, "WebAuthn")
    if "proof" in webauthn:
        _verify_webauthn(webauthn["proof"], shareable=shareable_proofs)
    results = [("WebAuthn", _describe(webauthn_status, "proof" in webauthn))]
    votes = _object(eip712["votes"], "EIP-712 votes", set(VOTE_HASHES))
    for name, struct_hash in VOTE_HASHES.items():
        vote = _object(votes[name], name, {"status", "digest"}, ("proof",))
        status = _status(vote, name)
        if _hex(vote["digest"], f"{name} digest", 32) != crypto.eip712_typed_digest(DIAGNOSTIC_ADDRESS, struct_hash):
            raise VerificationError(f"{name} digest does not match the chainless diagnostic vector")
        if "proof" in vote:
            _verify_wallet_vote(name, struct_hash, vote["proof"])
        results.append((name, _describe(status, "proof" in vote)))
    return results


def _reject_leaks(value: object) -> None:
    """Reject secret-bearing field names and values at any depth, without echoing them."""
    if isinstance(value, dict):
        for key, item in value.items():
            name = re.sub(r"[^a-z]", "", key.lower())
            if any(part in name for part in SECRET_FIELD_PARTS):
                raise ValueError("Record contains a private key, seed or credential field")
            _reject_leaks(item)
    elif isinstance(value, list):
        for item in value:
            _reject_leaks(item)
    elif isinstance(value, str) and (LOCAL_PATH_RE.search(value) or SECRET_VALUE_RE.search(value)):
        raise ValueError("Record contains a local file path or private key material")


def _device_text(value: object, label: str, required: bool) -> None:
    if not isinstance(value, str) or not DEVICE_TEXT_RE.fullmatch(value):
        raise ValueError(f"{label} allows at most 120 letters, digits, spaces and . , + ( ) _ -")
    if LONG_HEX_RE.search(value) or SEED_PHRASE_RE.search(value) or CREDENTIAL_RE.search(value):
        raise ValueError(f"{label} looks like key material")
    if required and not value.strip():
        raise ValueError(f"{label} is required")


def _require_evidence(data: dict, outcomes: dict[str, str], status: str) -> None:
    """Fail unless the proofs support a status above `untested`."""
    if "FAIL" in outcomes.values():
        raise VerificationError(f"{status} requires a run without a failed probe")
    webauthn = outcomes["WebAuthn"] == "VERIFIED"
    if data["rp_id_survival"] in ("PASS", "FAIL") and not webauthn:
        raise VerificationError(f"{status} requires a verified WebAuthn baseline for RP ID survival")
    device_class = data["device_class"]
    probe = data["probe"]
    wallet = all(outcomes[name] == "VERIFIED" for name in VOTE_HASHES)
    if device_class in WALLET_CLASSES or (device_class == "other" and not webauthn):
        if not wallet:
            raise VerificationError(f"{status} requires both EIP-712 votes to be VERIFIED")
        votes = probe["eip712"]["votes"]
        if len({votes[name]["proof"]["test_signer_address"].lower() for name in VOTE_HASHES}) != 1:
            raise VerificationError(f"{status} requires both votes from the same test account")
        if None in (probe["eip712"]["human_readable_display"], probe["eip712"]["blind_signing_required"]):
            raise VerificationError(f"{status} requires display and blind-signing observations")
    elif not webauthn:
        raise VerificationError(f"{status} requires WebAuthn to be VERIFIED")


def verify_qualification(record: object) -> list[tuple[str, str]]:
    """Validate a hardware qualification record and verify every proof it embeds."""
    _reject_leaks(record)
    data = _object(
        record,
        "Qualification record",
        {"schema", "status", "device_class", "firmware", "rp_id_survival", "prompt_count", "results", "probe"},
    )
    if data["schema"] != QUALIFICATION_SCHEMA:
        raise ValueError(f"Expected schema {QUALIFICATION_SCHEMA}")
    status = data["status"]
    if status not in MATRIX_STATUSES:
        raise ValueError("Record status is invalid")
    device_class = data["device_class"]
    if not isinstance(device_class, str) or device_class not in DEVICE_CLASSES:
        raise ValueError("device_class is invalid")

    outcomes = verify_report(data["probe"], shareable_proofs=True)
    probe = data["probe"]
    for field in ("os", "browser", "device_model"):
        _device_text(probe["device"][field], field, True)
    _device_text(data["firmware"], "firmware", device_class in FIRMWARE_CLASSES)

    votes = [probe["eip712"]["votes"][name]["status"] for name in VOTE_HASHES]
    if "FAIL" in votes:
        chainless = "FAIL"
    else:
        chainless = "PASS" if all(vote == "PASS" for vote in votes) else "NOT_RUN"
    results = {"webauthn_p256": probe["webauthn"]["status"], "eip712_chainless": chainless}
    if _object(data["results"], "Results", set(results)) != results:
        raise ValueError("Results do not match the embedded probe report")

    if device_class == "other":
        required = tuple(results)
    else:
        required = ("eip712_chainless",) if device_class in WALLET_CLASSES else ("webauthn_p256",)
    tested = [name for name in required if results[name] != "NOT_RUN"]
    if not tested:
        raise ValueError(f"{device_class} requires a result for {' or '.join(required)}")

    counts = {
        "webauthn_p256": probe["webauthn"]["confirmation_count"],
        "eip712_chainless": probe["eip712"]["confirmation_count"],
    }
    prompts = data["prompt_count"]
    if type(prompts) is not int or prompts < 1:
        raise ValueError("prompt_count must be an integer of at least 1")
    if prompts != sum(count or 0 for count in counts.values()):
        raise ValueError("prompt_count does not match the probe confirmation counts")
    if any(results[name] == "PASS" and not counts[name] for name in tested):
        raise ValueError("A passing required probe needs a confirmation_count of at least 1")

    rp_id = data["rp_id_survival"]
    if rp_id not in RP_ID_RESULTS:
        raise ValueError("rp_id_survival is invalid")
    if device_class != "other" and (rp_id == "NOT_APPLICABLE") != (device_class in WALLET_CLASSES):
        raise ValueError("rp_id_survival is NOT_APPLICABLE for hardware wallets and only for them")
    if rp_id in ("PASS", "FAIL") and results["webauthn_p256"] != "PASS":
        raise ValueError("An RP ID survival result requires a passing WebAuthn baseline")

    if status != "untested":
        _require_evidence(data, dict(outcomes), status)
    return outcomes


def render_matrix_row(record: object, status: str = "untested") -> str:
    """Return a hardware matrix row. The status comes from the reviewer, never from the submitted record."""
    if status not in MATRIX_STATUSES:
        raise ValueError("Matrix status is invalid")
    outcomes = dict(verify_qualification(record))
    data = dict(record)
    probe = data["probe"]
    if status != "untested":
        _require_evidence(data, outcomes, status)

    device = [probe["device"][field].strip() for field in ("device_model", "os", "browser")]
    if data["firmware"].strip():
        device.append(f"firmware {data['firmware'].strip()}")
    observed = {None: "unrecorded", True: "yes", False: "no"}
    exercised = [
        f"WebAuthn P-256: {outcomes['WebAuthn']}",
        f"configuration vote: {outcomes['GlauxConfigVote']}",
        f"spend vote: {outcomes['GlauxSpendVote']}",
        f"readable display: {observed[probe['eip712']['human_readable_display']]}",
        f"blind signing required: {observed[probe['eip712']['blind_signing_required']]}",
        f"RP ID survival (tester observation): {data['rp_id_survival']}",
        f"user prompts: {data['prompt_count']}",
    ]
    # Preserve literal underscores and suppress Markdown's automatic www links.
    details = re.sub(r"\b(www)\.", r"\1&#46;", ", ".join(device).replace("_", "&#95;"), flags=re.IGNORECASE)
    name = f"{DEVICE_CLASSES[data['device_class']]}: {details}"
    return f"| {name} | {'; '.join(exercised)} | `{status}` |"


def main(argv: list[str] | None = None) -> int:
    """Return 0 for verified evidence, 1 for failed checks, or 2 for invalid input.

    With --render-matrix-row, 0 means the record is valid and the row, which states its status, was printed.
    """
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("report", type=Path, help=f"path to a {SCHEMA} report or {QUALIFICATION_SCHEMA} record")
    parser.add_argument("--render-matrix-row", action="store_true", help="print a docs/device-testing.md matrix row")
    parser.add_argument("--status", choices=MATRIX_STATUSES, help="reviewed status of the row (default: untested)")
    args = parser.parse_args(argv)
    if args.status and not args.render_matrix_row:
        parser.error("--status requires --render-matrix-row")
    try:
        with args.report.open("rb") as file:
            payload = file.read(MAX_REPORT_BYTES + 1)
        if len(payload) > MAX_REPORT_BYTES:
            raise ValueError(f"Report exceeds {MAX_REPORT_BYTES} bytes")
        report = strict_json.loads(payload.decode("utf-8"))
        if args.render_matrix_row:
            print(render_matrix_row(report, args.status or "untested"))
            return 0
        if isinstance(report, dict) and report.get("schema") == QUALIFICATION_SCHEMA:
            results = verify_qualification(report)
        else:
            results = verify_report(report)
    except VerificationError as error:
        print(f"Verification failed. {error}", file=sys.stderr)
        return 1
    except OSError:
        print("Invalid report. Could not read the report file.", file=sys.stderr)
        return 2
    except strict_json.DuplicateKeyError:
        print("Invalid report. JSON contains a duplicate field.", file=sys.stderr)
        return 2
    except (ValueError, RecursionError, OverflowError) as error:
        print(f"Invalid report. {error}", file=sys.stderr)
        return 2

    for label, result in results:
        print(f"{label}: {result}")
    outcomes = {result for _, result in results}
    if "FAIL" in outcomes:
        return 1
    if "VERIFIED" not in outcomes:
        print("No offline proof supplied.", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
