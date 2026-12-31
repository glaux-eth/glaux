import base64
import hashlib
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


def webauthn_proof(*, ad_length=37, flags=0x05, fields=FIELDS, prefix=PREFIX, suffix=b"}", high_s=False,
                   rp_id="localhost"):
    rp_hash = hashlib.sha256(rp_id.encode()).digest()
    ad = (rp_hash + bytes([flags]) + bytes(223))[:ad_length]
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


def wallet_proof(digest, *, rpc_parity=27, secret=42):
    test_key = keys.PrivateKey(word(secret))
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


# Assembled from fragments so that the tree scan does not match this file.
HOME_PATH = "/Us" + "ers/example/key.json"


@pytest.fixture
def passkey_record(report):
    report["device"] = {"os": "iOS 18.2", "browser": "Safari 18.2", "device_model": "iPhone 15"}
    report["eip712"].update(human_readable_display=None, blind_signing_required=None, confirmation_count=None)
    report["eip712"]["votes"] = {
        name: {"status": "NOT_RUN", "digest": "0x" + digest} for name, digest in VECTORS.items()
    }
    return {
        "schema": "glaux-device-qualification/1",
        "status": "untested",
        "device_class": "iphone-secure-enclave",
        "firmware": "",
        "rp_id_survival": "NOT_RUN",
        "prompt_count": 2,
        "results": {"webauthn_p256": "PASS", "eip712_chainless": "NOT_RUN"},
        "probe": report,
    }


@pytest.fixture
def wallet_record(report):
    report["device"] = {"os": "macOS 15.2", "browser": "Firefox 133.0", "device_model": "Ledger Nano S Plus"}
    report["webauthn"] = {"kind": 2, "status": "NOT_RUN", "confirmation_count": None}
    return {
        "schema": "glaux-device-qualification/1",
        "status": "untested",
        "device_class": "ledger-eip712",
        "firmware": "1.3.0",
        "rp_id_survival": "NOT_APPLICABLE",
        "prompt_count": 2,
        "results": {"webauthn_p256": "NOT_RUN", "eip712_chainless": "PASS"},
        "probe": report,
    }


def run_record(tmp_path, record, *options):
    path = tmp_path / "record.json"
    path.write_text(json.dumps(record), encoding="utf-8")
    return probe.main([str(path), *options])


def test_qualification_verifies_record(tmp_path, passkey_record, capsys):
    assert run_record(tmp_path, passkey_record) == 0
    assert capsys.readouterr().out.splitlines() == [
        "WebAuthn: VERIFIED", "GlauxConfigVote: NOT_RUN", "GlauxSpendVote: NOT_RUN"
    ]


def test_qualification_renders_exact_untested_row_by_default(tmp_path, passkey_record, capsys):
    assert run_record(tmp_path, passkey_record, "--render-matrix-row") == 0
    assert capsys.readouterr().out == (
        "| iPhone passkey, declared Secure Enclave: iPhone 15, iOS 18.2, Safari 18.2 | "
        "WebAuthn P-256: VERIFIED; configuration vote: NOT_RUN; spend vote: NOT_RUN; "
        "readable display: unrecorded; blind signing required: unrecorded; "
        "RP ID survival (tester observation): NOT_RUN; user prompts: 2 | `untested` |\n"
    )


@pytest.mark.parametrize("status", ["community-verified", "founder-verified"])
@pytest.mark.parametrize("fixture", ["passkey_record", "wallet_record"])
def test_qualification_renders_reviewed_status(tmp_path, request, fixture, status, capsys):
    record = request.getfixturevalue(fixture)
    assert run_record(tmp_path, record, "--render-matrix-row", "--status", status) == 0
    row = capsys.readouterr().out.strip()
    assert row.count("|") == 4
    assert row.endswith(f"| `{status}` |")


def test_qualification_ignores_submitted_status_when_rendering(passkey_record):
    passkey_record["status"] = "founder-verified"
    assert probe.render_matrix_row(passkey_record).endswith("| `untested` |")


def test_qualification_renders_device_text_literally(passkey_record):
    passkey_record["probe"]["device"]["device_model"] = "Example _Model_ (www.example.test)"
    row = probe.render_matrix_row(passkey_record)
    assert row.count("|") == 4
    assert "Example &#95;Model&#95; (www&#46;example.test)" in row


@pytest.mark.parametrize("device_class", [name for name in probe.DEVICE_CLASSES if name not in probe.WALLET_CLASSES])
def test_qualification_accepts_webauthn_classes(passkey_record, device_class):
    passkey_record["device_class"] = device_class
    passkey_record["firmware"] = "5.7.1"
    assert probe.render_matrix_row(passkey_record, "community-verified")


def test_qualification_accepts_trezor(wallet_record):
    wallet_record["device_class"] = "trezor-eip712"
    assert "Trezor EIP-712: " in probe.render_matrix_row(wallet_record, "community-verified")


@pytest.mark.parametrize("status", ["community-verified", "founder-verified"])
def test_qualification_rejects_verified_status_without_proof(tmp_path, passkey_record, status, capsys):
    passkey_record["probe"]["webauthn"].pop("proof")
    assert probe.render_matrix_row(passkey_record).endswith("| `untested` |")
    assert run_record(tmp_path, passkey_record, "--render-matrix-row", "--status", status) == 1
    captured = capsys.readouterr()
    assert captured.out == ""
    assert "requires WebAuthn to be VERIFIED" in captured.err
    passkey_record["status"] = status
    assert run_record(tmp_path, passkey_record) == 1


def test_qualification_keeps_failed_run_untested(tmp_path, passkey_record, capsys):
    webauthn = passkey_record["probe"]["webauthn"]
    webauthn.pop("proof")
    webauthn["status"] = passkey_record["results"]["webauthn_p256"] = "FAIL"
    assert run_record(tmp_path, passkey_record) == 1
    assert run_record(tmp_path, passkey_record, "--render-matrix-row") == 0
    assert "WebAuthn P-256: FAIL" in capsys.readouterr().out
    assert run_record(tmp_path, passkey_record, "--render-matrix-row", "--status", "community-verified") == 1


def test_qualification_rejects_tampered_proof(tmp_path, passkey_record, capsys):
    proof = passkey_record["probe"]["webauthn"]["proof"]
    proof["signature"] = flip_first_byte(proof["signature"])
    assert run_record(tmp_path, passkey_record, "--render-matrix-row") == 1
    assert capsys.readouterr().out == ""


@pytest.mark.parametrize("proof_options", [
    {"fields": FIELDS + ',"example":"private diagnostic note"'},
    {"fields": FIELDS.replace("localhost:8000", "private.example")},
    {"fields": FIELDS + ',"topOrigin":"https://private.example"'},
    {"fields": FIELDS + ',"crossOrigin":false'},
    {"fields": FIELDS + ',"crossOrigin":1e400'},
    {"fields": FIELDS.replace(',"crossOrigin"', ', "crossOrigin"')},
    {"ad_length": 38, "flags": 0x85},
    {"flags": 0x45},
    {"rp_id": "example.test"},
])
def test_qualification_requires_public_webauthn_proof_profile(passkey_record, proof_options):
    report = passkey_record["probe"]
    report["webauthn"]["proof"] = webauthn_proof(**proof_options)
    assert probe.verify_report(report)[0] == ("WebAuthn", "VERIFIED")
    with pytest.raises(ValueError, match="(?i)shareable"):
        probe.verify_qualification(passkey_record)


@pytest.mark.parametrize(("origin", "rp_id"), [
    ("https://glaux-eth.github.io", "glaux-eth.github.io"),
    ("https://localhost", "localhost"),
])
def test_qualification_accepts_public_webauthn_origins(passkey_record, origin, rp_id):
    passkey_record["probe"]["webauthn"]["proof"] = webauthn_proof(
        fields=f'"origin":"{origin}","crossOrigin":false', rp_id=rp_id
    )
    assert probe.verify_qualification(passkey_record)[0] == ("WebAuthn", "VERIFIED")


@pytest.mark.parametrize("name", VECTORS)
def test_qualification_wallet_status_needs_both_proofs(wallet_record, name):
    wallet_record["probe"]["eip712"]["votes"][name].pop("proof")
    with pytest.raises(probe.VerificationError, match="both EIP-712 votes"):
        probe.render_matrix_row(wallet_record, "community-verified")


def test_qualification_wallet_status_needs_one_signer(wallet_record):
    vote = wallet_record["probe"]["eip712"]["votes"]["GlauxSpendVote"]
    vote["proof"] = wallet_proof(bytes.fromhex(VECTORS["GlauxSpendVote"]), secret=43)
    with pytest.raises(probe.VerificationError, match="same test account"):
        probe.render_matrix_row(wallet_record, "community-verified")


@pytest.mark.parametrize("field", ["human_readable_display", "blind_signing_required"])
def test_qualification_wallet_status_needs_observations(wallet_record, field):
    wallet_record["probe"]["eip712"][field] = None
    with pytest.raises(probe.VerificationError, match="observations"):
        probe.render_matrix_row(wallet_record, "founder-verified")


@pytest.mark.parametrize(("field", "value"), [
    ("schema", "glaux-device-qualification/0"),
    ("status", "verified"),
    ("device_class", "secure-enclave"),
    ("device_class", ["other"]),
    ("device_class", "ledger-eip712"),
    ("firmware", None),
    ("rp_id_survival", "yes"),
    ("rp_id_survival", None),
    ("rp_id_survival", "NOT_APPLICABLE"),
    ("prompt_count", 0),
    ("prompt_count", True),
    ("prompt_count", 2.0),
    ("prompt_count", 3),
    ("results", {}),
    ("results", {"webauthn_p256": "FAIL", "eip712_chainless": "NOT_RUN"}),
    ("results", {"webauthn_p256": "PASS", "eip712_chainless": "PASS"}),
    ("probe", None),
    ("notes", "unexpected"),
])
def test_qualification_rejects_invalid_fields(tmp_path, passkey_record, field, value, capsys):
    passkey_record[field] = value
    assert run_record(tmp_path, passkey_record, "--render-matrix-row") == 2
    assert capsys.readouterr().out == ""


@pytest.mark.parametrize("field", [
    "schema", "status", "device_class", "firmware", "rp_id_survival", "prompt_count", "results", "probe"
])
def test_qualification_rejects_missing_field(passkey_record, field):
    del passkey_record[field]
    with pytest.raises(ValueError, match="missing or unexpected"):
        probe.verify_qualification(passkey_record)


def test_qualification_requires_the_class_probe(passkey_record):
    passkey_record["probe"]["webauthn"] = {"kind": 2, "status": "NOT_RUN", "confirmation_count": 2}
    passkey_record["results"]["webauthn_p256"] = "NOT_RUN"
    with pytest.raises(ValueError, match="requires a result for webauthn_p256"):
        probe.verify_qualification(passkey_record)


def test_qualification_rejects_partial_wallet_run(wallet_record):
    wallet_record["probe"]["eip712"]["votes"]["GlauxSpendVote"] = {
        "status": "NOT_RUN", "digest": "0x" + VECTORS["GlauxSpendVote"]
    }
    wallet_record["results"]["eip712_chainless"] = "NOT_RUN"
    with pytest.raises(ValueError, match="requires a result for eip712_chainless"):
        probe.verify_qualification(wallet_record)


def test_qualification_requires_prompts_for_passing_probe(passkey_record):
    passkey_record["probe"]["webauthn"]["confirmation_count"] = None
    passkey_record["probe"]["eip712"]["confirmation_count"] = 2
    with pytest.raises(ValueError, match="passing required probe"):
        probe.verify_qualification(passkey_record)


def test_qualification_rp_id_result_needs_webauthn_baseline(passkey_record):
    passkey_record["device_class"] = "other"
    passkey_record["rp_id_survival"] = "PASS"
    webauthn = passkey_record["probe"]["webauthn"]
    webauthn.pop("proof")
    webauthn["status"] = passkey_record["results"]["webauthn_p256"] = "FAIL"
    with pytest.raises(ValueError, match="WebAuthn baseline"):
        probe.verify_qualification(passkey_record)


@pytest.mark.parametrize("rp_id", ["PASS", "FAIL"])
def test_qualification_reviewed_rp_id_needs_verified_webauthn(wallet_record, rp_id):
    wallet_record["device_class"] = "other"
    wallet_record["rp_id_survival"] = rp_id
    wallet_record["probe"]["webauthn"].update(status="PASS", confirmation_count=1)
    wallet_record["results"]["webauthn_p256"] = "PASS"
    wallet_record["prompt_count"] += 1
    assert probe.render_matrix_row(wallet_record).endswith("| `untested` |")
    with pytest.raises(probe.VerificationError, match="verified WebAuthn baseline"):
        probe.render_matrix_row(wallet_record, "community-verified")


@pytest.mark.parametrize("field", ["os", "browser", "device_model"])
def test_qualification_requires_device_metadata(passkey_record, field):
    passkey_record["probe"]["device"][field] = " "
    with pytest.raises(ValueError, match=f"{field} is required"):
        probe.verify_qualification(passkey_record)


@pytest.mark.parametrize("device_class", probe.FIRMWARE_CLASSES)
def test_qualification_requires_firmware(wallet_record, device_class):
    wallet_record["device_class"] = device_class
    wallet_record["firmware"] = ""
    with pytest.raises(ValueError, match="firmware is required"):
        probe.verify_qualification(wallet_record)


@pytest.mark.parametrize("value", [
    pytest.param("a | b", id="table-break"),
    pytest.param("a\nb", id="newline"),
    pytest.param("a\rb", id="carriage-return"),
    pytest.param("a\x00b", id="control"),
    pytest.param("a\x7fb", id="delete"),
    pytest.param("[link](x)", id="markdown-link"),
    pytest.param("<script></script>", id="html"),
    pytest.param("someone@example.com", id="email"),
    pytest.param("ab" * 32, id="raw-private-key"),
    pytest.param("abandon " * 11 + "about", id="seed-phrase"),
    pytest.param("Abandon " * 11 + "About", id="title-case-seed-phrase"),
    pytest.param("ghp_" + "Z" * 36, id="access-token"),
    pytest.param("AKIA" + "Z" * 16, id="cloud-access-key"),
    pytest.param("x" * 121, id="oversized"),
])
@pytest.mark.parametrize("field", ["firmware", "device_model"])
def test_qualification_rejects_unsafe_device_text(passkey_record, field, value):
    target = passkey_record if field == "firmware" else passkey_record["probe"]["device"]
    target[field] = value
    # The embedded report validator rejects an oversized device field before the record rules run.
    with pytest.raises(ValueError, match=f"{field}|Device metadata"):
        probe.verify_qualification(passkey_record)


@pytest.mark.parametrize("key", [
    "private_key", "privateKey", "PrivKey", "client_secret", "seed_phrase", "mnemonic", "password", "credential_id",
    "rawId",
])
@pytest.mark.parametrize("section", ["record", "proof"])
def test_qualification_rejects_secret_fields(tmp_path, passkey_record, section, key, capsys):
    target = passkey_record if section == "record" else passkey_record["probe"]["webauthn"]["proof"]
    target[key] = "do-not-echo"
    assert run_record(tmp_path, passkey_record, "--render-matrix-row") == 2
    captured = capsys.readouterr()
    assert "credential field" in captured.err
    assert "do-not-echo" not in captured.out + captured.err


@pytest.mark.parametrize("value", [
    HOME_PATH,
    "/" + "home/example/key.json",
    "C:\\Users\\example\\key.json",
    "file:key.json",
    "~/key.json",
    "-----BEGIN PRIVATE KEY-----",
    "xprv" + "A" * 40,
])
@pytest.mark.parametrize("field", ["firmware", "clientDataFields"])
def test_qualification_rejects_leaked_values(tmp_path, passkey_record, field, value, capsys):
    target = passkey_record if field == "firmware" else passkey_record["probe"]["webauthn"]["proof"]
    target[field] = value
    assert run_record(tmp_path, passkey_record) == 2
    captured = capsys.readouterr()
    assert "local file path or private key material" in captured.err
    assert value not in captured.out + captured.err


def test_matrix_row_rejects_probe_report(tmp_path, report, capsys):
    assert run_record(tmp_path, report, "--render-matrix-row") == 2
    assert capsys.readouterr().out == ""


def test_status_requires_matrix_row(tmp_path, passkey_record):
    with pytest.raises(SystemExit) as error:
        run_record(tmp_path, passkey_record, "--status", "community-verified")
    assert error.value.code == 2


@pytest.mark.parametrize("literal", ["NaN", "Infinity", "-Infinity", "1e400", "true"])
def test_qualification_rejects_non_integer_json_prompt_count(tmp_path, passkey_record, literal, capsys):
    path = tmp_path / "record.json"
    payload = json.dumps(passkey_record).replace('"prompt_count": 2', f'"prompt_count": {literal}')
    path.write_text(payload, encoding="utf-8")
    assert probe.main([str(path), "--render-matrix-row"]) == 2
    assert capsys.readouterr().out == ""


def test_cli_does_not_echo_duplicate_field_name(tmp_path, capsys):
    path = tmp_path / "record.json"
    path.write_text('{"private-example":1,"private-example":2}', encoding="utf-8")
    assert probe.main([str(path)]) == 2
    assert "private-example" not in capsys.readouterr().err


def test_cli_does_not_echo_unreadable_report_path(tmp_path, capsys):
    path = tmp_path / "unreadable-report.json"
    assert probe.main([str(path)]) == 2
    assert str(path) not in capsys.readouterr().err


def test_probe_page_matches_qualification_schema():
    page = (ROOT / "docs/device-probe/index.html").read_text(encoding="utf-8")

    def options(select_id):
        block = re.search(rf'<select id="{select_id}">(.*?)</select>', page, re.DOTALL)
        assert block is not None
        return [value for value in re.findall(r'<option value="([^"]*)"', block[1]) if value]

    assert options("device-class") == list(probe.DEVICE_CLASSES)
    assert options("rp-id-survival") == list(probe.RP_ID_RESULTS)
    assert f'schema: "{probe.QUALIFICATION_SCHEMA}", status: "untested"' in page


def test_probe_csp_authorizes_only_the_static_inline_blocks():
    page = (ROOT / "docs/device-probe/index.html").read_text(encoding="utf-8").encode("utf-8")
    policy = re.search(rb'<meta http-equiv="Content-Security-Policy" content="([^"]+)">', page)[1]
    directives = dict(directive.strip().split(maxsplit=1) for directive in policy.split(b";"))
    assert directives[b"default-src"] == directives[b"connect-src"] == b"'none'"
    assert b"'unsafe-inline'" not in policy
    for tag in (b"script", b"style"):
        block, = re.findall(rb"<" + tag + rb">(.*?)</" + tag + rb">", page, re.DOTALL)
        digest = base64.b64encode(hashlib.sha256(block).digest())
        assert directives[tag + b"-src"] == b"'sha256-" + digest + b"'"
    assert not re.search(rb"<[a-z][^>]*\s(?:on[a-z]+|style)\s*=", page, re.IGNORECASE)
