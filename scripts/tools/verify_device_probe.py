"""Verify Glaux Device Compatibility Kit reports offline."""

from __future__ import annotations

import argparse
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


def _verify_webauthn(proof: object) -> None:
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


def verify_report(report: object) -> list[tuple[str, str]]:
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
        _verify_webauthn(webauthn["proof"])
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


def main(argv: list[str] | None = None) -> int:
    """Return 0 for verified evidence, 1 for failed checks, or 2 for invalid input."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("report", type=Path, help="path to a glaux-device-probe/1 JSON report")
    args = parser.parse_args(argv)
    try:
        with args.report.open("rb") as file:
            payload = file.read(MAX_REPORT_BYTES + 1)
        if len(payload) > MAX_REPORT_BYTES:
            raise ValueError(f"Report exceeds {MAX_REPORT_BYTES} bytes")
        results = verify_report(strict_json.loads(payload.decode("utf-8")))
    except VerificationError as error:
        print(f"Verification failed. {error}", file=sys.stderr)
        return 1
    except (OSError, ValueError, RecursionError, OverflowError) as error:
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
