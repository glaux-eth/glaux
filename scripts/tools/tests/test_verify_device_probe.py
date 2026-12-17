import json
import re
import sys
from pathlib import Path

import pytest
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, utils
from eth_keys import keys

ROOT = Path(__file__).resolve().parents[3]
# Keep direct pytest invocation working in a checkout with no installed Glaux package.
sys.path.insert(0, str(ROOT))
from scripts.recovery import crypto, signatures  # noqa: E402
from scripts.tools import verify_device_probe as probe  # noqa: E402

PREFIX = b'{"type":"webauthn.get","challenge":"VHwF2Qk88QBNRCal0DICz1AMInd6h_BcGKwkfjj8Vy4",'
FIELDS = '"origin":"http://localhost:8000","crossOrigin":false'
VECTORS = {
    "GlauxConfigVote": "73c057ec9f65db1f2b44dd789985e3a2382975d2e5244121e17077ead847d843",
    "GlauxSpendVote": "92d6fba3922fe821d65f056d6578197db17cf86cc1f2e16b2ddf96da1cdeab26",
}


def hex_value(value):
    return "0x" + value.hex()


def word(number):
    return number.to_bytes(32, "big")


def webauthn_proof(*, ad_length=37, flags=0x05, fields=FIELDS, prefix=PREFIX, suffix=b"}", high_s=False):
    ad = (bytes(32) + bytes([flags]) + bytes(223))[:ad_length]
    client_data = prefix + fields.encode() + suffix
    digest = hashes.Hash(hashes.SHA256())
    digest.update(client_data)
    key = ec.derive_private_key(42, ec.SECP256R1())
    public = key.public_key().public_bytes(serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint)
    raw_der = key.sign(ad + digest.finalize(), ec.ECDSA(hashes.SHA256()))
    r, s = utils.decode_dss_signature(raw_der)
    if high_s:
        s = max(s, signatures.P256_N - s)
    return {
        "public_key": hex_value(public[1:]),
        "authenticatorData": hex_value(ad),
        "clientDataFields": fields,
        "signature": hex_value(word(r) + word(s)),
    }


def wallet_proof(digest, *, rpc_parity=27):
    test_key = keys.PrivateKey(word(42))
    signed = test_key.sign_msg_hash(digest)
    return {
        "test_signer_address": test_key.public_key.to_address(),
        "signature": hex_value(word(signed.r) + word(signed.s) + bytes([signed.v + rpc_parity])),
        "compact_signature": hex_value(word(signed.r) + word(signed.s | (signed.v << 255))),
    }


@pytest.fixture
def report():
    return {
        "schema": "glaux-device-probe/1",
        "device": {"os": "Example OS", "browser": "Example Browser", "device_model": ""},
        "webauthn": {"kind": 2, "status": "PASS", "confirmation_count": 2, "proof": webauthn_proof()},
        "eip712": {
            "kind": 4,
            "human_readable_display": True,
            "blind_signing_required": False,
            "confirmation_count": 2,
            "votes": {
                name: {"status": "PASS", "digest": "0x" + digest, "proof": wallet_proof(bytes.fromhex(digest))}
                for name, digest in VECTORS.items()
            },
        },
    }


def run_report(tmp_path, report):
    path = tmp_path / "report.json"
    path.write_text(json.dumps(report), encoding="utf-8")
    return probe.main([str(path)])


def flip_first_byte(value):
    raw = bytes.fromhex(value[2:])
    return hex_value(bytes([raw[0] ^ 1]) + raw[1:])


@pytest.mark.parametrize("name", ["DOMAIN_TYPEHASH", "CONFIG_VOTE_TYPEHASH", "SPEND_VOTE_TYPEHASH"])
def test_typehashes_match_contract(name):
    source = ROOT / "src/lib/GlauxConstants.sol"
    match = re.search(rf'{name}\s*=\s*keccak256\(\s*"([^"]+)"\s*\)', source.read_text(encoding="utf-8"))
    assert match is not None
    assert getattr(crypto, name) == crypto.keccak(text=match[1])


def test_cli_accepts_all_proofs(tmp_path, report, capsys):
    assert run_report(tmp_path, report) == 0
    assert capsys.readouterr().out.splitlines() == [
        "WebAuthn: VERIFIED", "GlauxConfigVote: VERIFIED", "GlauxSpendVote: VERIFIED"
    ]


def test_cli_accepts_partial_report(tmp_path, report, capsys):
    report["eip712"]["votes"]["GlauxConfigVote"].pop("proof")
    report["eip712"]["votes"]["GlauxSpendVote"] = {
        "status": "NOT_RUN",
        "digest": "0x" + VECTORS["GlauxSpendVote"],
    }
    assert run_report(tmp_path, report) == 0
    assert "GlauxConfigVote: PASS reported, proof omitted" in capsys.readouterr().out


def test_cli_rejects_report_without_evidence(tmp_path, report, capsys):
    report["webauthn"].pop("proof")
    for vote in report["eip712"]["votes"].values():
        vote.pop("proof")
    assert run_report(tmp_path, report) == 1
    assert "No offline proof supplied" in capsys.readouterr().err


def test_cli_returns_failure_for_reported_failure(tmp_path, report, capsys):
    report["webauthn"].pop("proof")
    report["webauthn"]["status"] = "FAIL"
    assert run_report(tmp_path, report) == 1
    assert "WebAuthn: FAIL" in capsys.readouterr().out


@pytest.mark.parametrize("payload", [
    pytest.param(b"{", id="invalid-syntax"),
    pytest.param(b'{"schema":"x","schema":"y"}', id="duplicate-key"),
    pytest.param(b'{"schema":NaN}', id="nonfinite-number"),
    pytest.param(b"\xff", id="invalid-utf8"),
    pytest.param(b"[]", id="unexpected-array"),
    pytest.param(b" " * (probe.MAX_REPORT_BYTES + 1), id="oversized"),
    pytest.param(b"[" * 2_000 + b"]" * 2_000, id="excessive-nesting"),
])
def test_cli_rejects_malformed_or_oversized_json(tmp_path, payload, capsys):
    path = tmp_path / "bad.json"
    path.write_bytes(payload)
    assert probe.main([str(path)]) == 2
    assert "Invalid report." in capsys.readouterr().err


@pytest.mark.parametrize("schema", [None, "glaux-device-probe/0"])
def test_cli_rejects_missing_or_wrong_schema(tmp_path, report, schema):
    if schema is None:
        del report["schema"]
    else:
        report["schema"] = schema
    assert run_report(tmp_path, report) == 2


@pytest.mark.parametrize(("section", "field", "value"), [
    ("device", "os", "\ud800"),
    ("device", "wallet_address", "unexpected"),
    ("webauthn", "kind", 2.0),
    ("webauthn", "status", "UNKNOWN"),
    ("webauthn", "status", "NOT_RUN"),
    ("webauthn", "confirmation_count", True),
    ("eip712", "confirmation_count", 1_000),
    ("eip712", "human_readable_display", 1),
])
def test_cli_rejects_invalid_report_fields(tmp_path, report, section, field, value):
    report[section][field] = value
    assert run_report(tmp_path, report) == 2


@pytest.mark.parametrize("ad_length", [37, 255])
def test_webauthn_accepts_boundary_lengths_and_high_s(report, ad_length):
    # 1966 UTF-8 bytes but only 983 Unicode characters.
    report["webauthn"]["proof"] = webauthn_proof(ad_length=ad_length, fields="é" * 983, high_s=True)
    assert probe.verify_report(report)[0] == ("WebAuthn", "VERIFIED")


@pytest.mark.parametrize("ad_length", [36, 256])
def test_webauthn_rejects_authenticator_data_lengths(report, ad_length):
    report["webauthn"]["proof"] = webauthn_proof(ad_length=ad_length)
    with pytest.raises(ValueError, match="authenticatorData"):
        probe.verify_report(report)


@pytest.mark.parametrize("flags", [0x00, 0x01, 0x04])
def test_webauthn_rejects_missing_up_or_uv(tmp_path, report, flags, capsys):
    report["webauthn"]["proof"] = webauthn_proof(flags=flags)
    assert run_report(tmp_path, report) == 1
    assert "both UP and UV" in capsys.readouterr().err


def test_webauthn_rejects_oversized_client_fields(report):
    report["webauthn"]["proof"] = webauthn_proof(fields="é" * 984)
    with pytest.raises(ValueError, match="1966 UTF-8 bytes"):
        probe.verify_report(report)


@pytest.mark.parametrize(("prefix", "suffix"), [
    (b"{ " + PREFIX[1:], b"}"),
    (PREFIX.replace(b"webauthn.get", b"webauthn.create"), b"}"),
    (PREFIX.replace(b'","challenge', b'", "challenge'), b"}"),
    (PREFIX.replace(b'4",', b'0",'), b"}"),
    (PREFIX.replace(b'4",', b'4=",'), b"}"),
    (PREFIX, b"}\n"),
])
def test_webauthn_rejects_signature_over_noncanonical_client_data(tmp_path, report, prefix, suffix, capsys):
    report["webauthn"]["proof"] = webauthn_proof(prefix=prefix, suffix=suffix)
    assert run_report(tmp_path, report) == 1
    assert "exact clientDataJSON reconstruction" in capsys.readouterr().err


@pytest.mark.parametrize("name", ["authenticatorData", "clientDataFields", "public_key", "signature"])
def test_webauthn_rejects_tampered_proof(report, name):
    proof = report["webauthn"]["proof"]
    proof[name] = proof[name] + " " if name == "clientDataFields" else flip_first_byte(proof[name])
    with pytest.raises(probe.VerificationError, match="WebAuthn signature"):
        probe.verify_report(report)


@pytest.mark.parametrize("index", [0, 1])
@pytest.mark.parametrize("scalar", [0, signatures.P256_N])
def test_webauthn_rejects_invalid_scalar(report, index, scalar):
    proof = report["webauthn"]["proof"]
    raw = bytearray.fromhex(proof["signature"][2:])
    raw[index * 32:(index + 1) * 32] = word(scalar)
    proof["signature"] = hex_value(raw)
    with pytest.raises(probe.VerificationError, match="WebAuthn signature"):
        probe.verify_report(report)


def test_webauthn_rejects_out_of_field_coordinate(report):
    proof = report["webauthn"]["proof"]
    proof["public_key"] = "0x" + "ff" * 32 + proof["public_key"][66:]
    with pytest.raises(probe.VerificationError, match="WebAuthn signature"):
        probe.verify_report(report)


@pytest.mark.parametrize("name", VECTORS)
def test_wallet_accepts_zero_based_recovery_parity(report, name):
    report["eip712"]["votes"][name]["proof"] = wallet_proof(bytes.fromhex(VECTORS[name]), rpc_parity=0)
    assert (name, "VERIFIED") in probe.verify_report(report)


@pytest.mark.parametrize("name", VECTORS)
def test_wallet_rejects_tampered_report_digest(tmp_path, report, name, capsys):
    vote = report["eip712"]["votes"][name]
    vote["digest"] = flip_first_byte(vote["digest"])
    assert run_report(tmp_path, report) == 1
    assert "digest does not match" in capsys.readouterr().err


@pytest.mark.parametrize("name", VECTORS)
def test_wallet_rejects_signature_over_wrong_message(tmp_path, report, name, capsys):
    vote = report["eip712"]["votes"][name]
    other_digest = next(digest for other, digest in VECTORS.items() if other != name)
    vote["proof"] = wallet_proof(bytes.fromhex(other_digest))
    assert run_report(tmp_path, report) == 1
    assert "does not recover" in capsys.readouterr().err


@pytest.mark.parametrize("name", VECTORS)
def test_wallet_rejects_tampered_signature_even_if_compact_matches(report, name):
    proof = report["eip712"]["votes"][name]["proof"]
    proof["signature"] = flip_first_byte(proof["signature"])
    proof["compact_signature"] = flip_first_byte(proof["compact_signature"])
    with pytest.raises(probe.VerificationError, match="does not recover"):
        probe.verify_report(report)


@pytest.mark.parametrize("field", ["signature", "compact_signature", "test_signer_address"])
def test_wallet_rejects_wrong_proof_lengths(report, field):
    proof = report["eip712"]["votes"]["GlauxConfigVote"]["proof"]
    proof[field] = proof[field][:-2]
    with pytest.raises(ValueError, match="0x-prefixed hex"):
        probe.verify_report(report)


@pytest.mark.parametrize(("field", "message"), [
    ("compact_signature", "EIP-2098"),
    ("test_signer_address", "does not recover"),
])
def test_wallet_rejects_tampered_compact_or_signer(report, field, message):
    proof = report["eip712"]["votes"]["GlauxConfigVote"]["proof"]
    proof[field] = flip_first_byte(proof[field])
    with pytest.raises(probe.VerificationError, match=message):
        probe.verify_report(report)


@pytest.mark.parametrize(("r", "s", "v", "message"), [
    (1, 1, 29, "parity"),
    (0, 1, 27, "low-s"),
    (signatures.SECP256K1_N, 1, 27, "low-s"),
    (1, 0, 27, "low-s"),
    (1, signatures.SECP256K1_N // 2 + 1, 27, "low-s"),
])
def test_wallet_rejects_invalid_scalars_and_recovery_parity(report, r, s, v, message):
    proof = report["eip712"]["votes"]["GlauxConfigVote"]["proof"]
    proof["signature"] = hex_value(word(r) + word(s) + bytes([v]))
    with pytest.raises(probe.VerificationError, match=message):
        probe.verify_report(report)
