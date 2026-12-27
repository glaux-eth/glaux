# SPDX-License-Identifier: MIT
"""Wire-format regressions, canonical vectors, and optional OpenSSL interoperability."""

from __future__ import annotations

import hashlib
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

if __package__:
    from . import webauthn_pqc_cose as wpc
else:
    import webauthn_pqc_cose as wpc

SCRIPT = Path(wpc.__file__).resolve()
VECTOR_SHA256 = "31e26ec4f03a4f5d7c8c0cbdd47079bd4fe257b0753c666e775e3bf1bf7a8c3f"
ONE = (1).to_bytes(32, "big")
GX = wpc.P256_GX.to_bytes(32, "big")
GY = wpc.P256_GY.to_bytes(32, "big")


class TestWebAuthnPqcCose(unittest.TestCase):
    def setUp(self) -> None:
        self.rp_id_hash = hashlib.sha256(b"rp.glaux.example").digest()
        self.aaguid = bytes(range(16))
        self.cred_id = bytes(range(32, 64))
        self.flags_at = wpc.FLAG_UP | wpc.FLAG_UV | wpc.FLAG_AT

    def _attested(self, cose: bytes, *, count: int = 7, extensions: dict | None = None) -> bytes:
        return wpc.encode_authenticator_data(
            self.rp_id_hash, self.flags_at | (wpc.FLAG_ED if extensions is not None else 0), count,
            aaguid=self.aaguid, credential_id=self.cred_id, cose_key_bytes=cose, extensions=extensions,
        )

    def test_ml_dsa_cose_attestation_and_spki_round_trips(self) -> None:
        for alg, name, length, sig_len, prefix in (
            (-48, "ML-DSA-44", 1312, 2420, "30820532300b06096086480165030403110382052100"),
            (-49, "ML-DSA-65", 1952, 3309, "308207b2300b0609608648016503040312038207a100"),
            (-50, "ML-DSA-87", 2592, 4627, "30820a32300b060960864801650304031303820a2100"),
        ):
            with self.subTest(alg=alg):
                pub = bytes((i * 73 + 19) & 0xFF for i in range(length))
                cose = wpc.encode_cose_akp_public_key(alg, pub)
                auth_data = self._attested(cose)
                parsed = wpc.parse_attestation_object(wpc.encode_attestation_object(auth_data))
                self.assertEqual(parsed.fmt, "none")
                self.assertEqual(parsed.att_stmt, {})
                self.assertEqual(parsed.auth_data_bytes, auth_data)
                self.assertEqual(
                    parsed.auth_data,
                    wpc.ParsedAuthenticatorData(
                        self.rp_id_hash, self.flags_at, 7, self.aaguid, self.cred_id, cose,
                        wpc.ParsedCosePublicKey(7, alg, name, pub), None,
                    ),
                )
                spki = wpc.encode_spki_der_ml_dsa(alg, pub)
                self.assertEqual(spki, bytes.fromhex(prefix) + pub)
                self.assertEqual(wpc.decode_spki_der_ml_dsa(alg, spki), pub)
                self.assertEqual(wpc.ML_DSA_SPECS[alg]["sig_len"], sig_len)
                for bad_len in (length - 1, length + 1):
                    bad = b"\xaa" * bad_len
                    with self.assertRaises(wpc.WebAuthnError):
                        wpc.encode_cose_akp_public_key(alg, bad)
                    with self.assertRaises(wpc.WebAuthnError):
                        wpc.parse_cose_public_key(wpc.encode_cbor({1: 7, 3: alg, -1: bad}))
                    with self.assertRaises(wpc.WebAuthnError):
                        wpc.encode_spki_der_ml_dsa(alg, bad)
                for bad in (spki[:-1], spki + b"\x00", b"\x31" + spki[1:],
                            spki[: len(prefix) // 2 - 1] + b"\x01" + pub):
                    with self.assertRaises(wpc.WebAuthnError):
                        wpc.decode_spki_der_ml_dsa(alg, bad)
                with self.assertRaises(wpc.WebAuthnError):
                    wpc.decode_spki_der_ml_dsa(-49 if alg == -48 else -48, spki)

    def test_akp_rejects_private_seed_and_other_invalid_labels(self) -> None:
        akp = {1: 7, 3: -49, -1: b"\x11" * 1952}
        with self.assertRaisesRegex(wpc.WebAuthnError, "private seed"):
            wpc.parse_cose_public_key(wpc.encode_cbor({**akp, -2: b"\x22" * 32}))
        for invalid in (
            {**akp, 4: []}, {**akp, "1": 7}, {True: 7, 3: -49, -1: akp[-1]},
            {**akp, 1: True}, {**akp, 3: -7}, {**akp, 3: -49.0}, {**akp, -1: "not bytes"},
        ):
            with self.assertRaises(wpc.WebAuthnError):
                wpc.parse_cose_public_key_map(invalid)
        with self.assertRaises(wpc.WebAuthnError):
            wpc.encode_cose_akp_public_key(-7, akp[-1])
        with self.assertRaises(wpc.WebAuthnError):
            wpc.encode_spki_der_ml_dsa(-7, akp[-1])
        with self.assertRaises(wpc.WebAuthnError):
            wpc.decode_spki_der_ml_dsa(-7, ONE)

    def test_es256_attestation_and_point_validation(self) -> None:
        x_int, y_int = wpc.p256_scalar_mult_g(0x123456789ABCDEF)
        x, y = x_int.to_bytes(32, "big"), y_int.to_bytes(32, "big")
        auth_data = self._attested(wpc.encode_cose_es256_public_key(x, y), count=42)
        parsed = wpc.parse_attestation_object(wpc.encode_attestation_object(auth_data)).auth_data
        self.assertEqual(parsed.public_key, wpc.ParsedCosePublicKey(2, -7, "ES256", x + y, 1, x, y))
        self.assertEqual(parsed.sign_count, 42)
        self.assertEqual(wpc.p256_scalar_mult_g(1), (wpc.P256_GX, wpc.P256_GY))
        for scalar in (0, wpc.P256_N, True):
            with self.assertRaises(wpc.WebAuthnError):
                wpc.p256_scalar_mult_g(scalar)
        for x_int, y_int in ((1, 1), (-1, wpc.P256_GY), (wpc.P256_P, wpc.P256_GY), (wpc.P256_GX, wpc.P256_P)):
            self.assertFalse(wpc.p256_is_on_curve(x_int, y_int))
        for coords in ((ONE, ONE), (GX[:-1], GY), (GX, GY[:-1])):
            with self.assertRaises(wpc.WebAuthnError):
                wpc.encode_cose_es256_public_key(*coords)
        es256 = {1: 2, 3: -7, -1: 1, -2: GX, -3: GY}
        for invalid in (
            {**es256, -2: ONE, -3: ONE}, {**es256, -1: True}, {**es256, -1: 2},
            {**es256, 3: -49}, {**es256, -2: "x"}, {**es256, -3: GY[:-1]}, {**es256, 4: []},
        ):
            with self.assertRaises(wpc.WebAuthnError):
                wpc.parse_cose_public_key(wpc.encode_cbor(invalid))

    def test_cbor_deterministic_keys_integer_bounds_and_prefix(self) -> None:
        values = {"\ufefffmt": [True, False, None], b"\xff": "🔑", -1: 0, 24: 1}
        encoded = bytes.fromhex("a4181801200041ff64f09f949166efbbbf666d7483f5f4f6")
        self.assertEqual(wpc.encode_cbor(values), encoded)
        self.assertEqual(wpc.decode_cbor(encoded), values)
        self.assertEqual(wpc.decode_cbor_prefix(b"\x00" + encoded + b"\x00", 1), (values, len(encoded) + 1))
        for integer in (23, 24, 255, 256, 65535, 65536, 0xFFFFFFFF, 0x100000000, (1 << 64) - 1):
            self.assertEqual(wpc.decode_cbor(wpc.encode_cbor(integer)), integer)
            self.assertEqual(wpc.decode_cbor(wpc.encode_cbor(-1 - integer)), -1 - integer)

    def test_cbor_malformed_inputs(self) -> None:
        for raw in (
            "", "1805", "190020", "3806", "1a0000ffff", "1b00000000ffffffff", "3a0000ffff", "3b00000000ffffffff",
            "5817", "7817", "9800", "b800", "18", "1901", "1a000001", "1b00000000000000",
            "bf0107ff", "5f41aaff", "7fff", "9fff", "1c", "1d", "1e", "ff",
            "a201070102", "a263666d74646e6f6e6563666d74646e6f6e65", "a2410100410101", "a1f501", "a18001",
            "a1010700", "0100", "62c328", "63eda080", "c000", "f7", "f814", "f93c00", "4201", "8201", "a101",
        ):
            with self.subTest(raw=raw), self.assertRaises(wpc.CborError):
                wpc.decode_cbor(bytes.fromhex(raw))
        for head in (0x5B, 0x7B, 0x9B, 0xBB):
            with self.assertRaises(wpc.CborError):
                wpc.decode_cbor(bytes([head]) + b"\xff" * 8)
        for offset in (-1, 1, True, 0.5):
            with self.assertRaises(wpc.CborError):
                wpc.decode_cbor_prefix(b"\x01", offset)
        for value in (1 << 64, -(1 << 64) - 1, "\ud800", "\udc00", {True: 1}, {1}, 1.5):
            with self.assertRaises(wpc.CborError):
                wpc.encode_cbor(value)
        nested = 0
        for _ in range(wpc.MAX_CBOR_DEPTH):
            nested = [nested]
        self.assertEqual(wpc.decode_cbor(wpc.encode_cbor(nested)), nested)
        with self.assertRaises(wpc.CborError):
            wpc.encode_cbor([nested])
        with self.assertRaises(wpc.CborError):
            wpc.decode_cbor(b"\x81" + wpc.encode_cbor(nested))

    def test_authenticator_data_at_extensions_backup_flags_and_bounds(self) -> None:
        no_at = wpc.encode_authenticator_data(self.rp_id_hash, wpc.FLAG_UP | wpc.FLAG_UV, 9)
        with self.assertRaises(wpc.WebAuthnError):
            wpc.parse_authenticator_data(no_at, require_attested_credential=True)
        with self.assertRaises(wpc.WebAuthnError):
            wpc.parse_attestation_object(wpc.encode_attestation_object(no_at), require_attested_credential=True)
        self.assertIsNone(wpc.parse_authenticator_data(no_at, require_attested_credential=False).public_key)
        for bad_opt in (None, 0, ""):
            with self.assertRaisesRegex(wpc.WebAuthnError, "missing AT flag"):
                wpc.parse_authenticator_data(no_at, require_attested_credential=bad_opt)
            with self.assertRaisesRegex(wpc.WebAuthnError, "missing AT flag"):
                wpc.parse_attestation_object(
                    wpc.encode_attestation_object(no_at), require_attested_credential=bad_opt
                )

        pub = b"\x55" * 1952
        cose = wpc.encode_cose_akp_public_key(-49, pub)
        with_at = self._attested(cose)
        extensions = {"credProps": {"rk": True}}
        with_ed = self._attested(cose, count=3, extensions=extensions)
        parsed = wpc.parse_authenticator_data(with_ed)
        self.assertEqual(parsed.extensions, extensions)
        assert parsed.public_key is not None
        self.assertEqual(parsed.public_key.pub_bytes, pub)
        for data in (with_at, with_ed):
            with self.assertRaises(wpc.WebAuthnError):
                wpc.parse_authenticator_data(data + b"\x00")
        with self.assertRaises(wpc.WebAuthnError):
            wpc.parse_authenticator_data(with_at[:32] + bytes([self.flags_at | wpc.FLAG_ED]) + with_at[33:] + b"\x80")
        for size in (36, 54, 55, 55 + len(self.cred_id) - 1):
            with self.assertRaises(wpc.WebAuthnError):
                wpc.parse_authenticator_data(with_at[:size])
        for bad_length in (0, 1024):
            with self.assertRaises(wpc.WebAuthnError):
                wpc.parse_authenticator_data(with_at[:53] + bad_length.to_bytes(2, "big") + with_at[55:])
            with self.assertRaises(wpc.WebAuthnError):
                wpc.encode_authenticator_data(
                    self.rp_id_hash, self.flags_at, 0, aaguid=self.aaguid,
                    credential_id=bytes(bad_length), cose_key_bytes=cose,
                )
        for flags in (True, 256, wpc.FLAG_UP | wpc.FLAG_BS):
            with self.assertRaises(wpc.WebAuthnError):
                wpc.encode_authenticator_data(self.rp_id_hash, flags, 0)
        raw_bad = self.rp_id_hash + bytes([wpc.FLAG_UP | wpc.FLAG_BS]) + bytes(4)
        with self.assertRaises(wpc.WebAuthnError):
            wpc.parse_authenticator_data(raw_bad, require_attested_credential=False)
        valid_flags = wpc.FLAG_UP | wpc.FLAG_BE | wpc.FLAG_BS
        valid = wpc.encode_authenticator_data(self.rp_id_hash, valid_flags, 0)
        self.assertEqual(wpc.parse_authenticator_data(valid, require_attested_credential=False).flags, valid_flags)

    def test_attestation_structure_and_bom_preservation(self) -> None:
        self.assertEqual(wpc.decode_cbor(bytes.fromhex("66efbbbf666d74")), "\ufefffmt")
        auth_data = wpc.encode_authenticator_data(self.rp_id_hash, wpc.FLAG_UP, 1)
        with self.assertRaises(wpc.WebAuthnError):
            wpc.encode_attestation_object(auth_data, fmt="none", att_stmt={"sig": b"\x00"})
        for obj in (
            {"fmt": "none", "attStmt": {"sig": b"\x00"}, "authData": auth_data},
            {"fmt": "none", "attStmt": {}, "authData": auth_data, "extra": 1},
            {"fmt": "", "attStmt": {}, "authData": auth_data},
            {"fmt": "none", "attStmt": [], "authData": auth_data},
            {"fmt": "none", "attStmt": {}, "authData": []},
            {"\ufefffmt": "none", "\ufeffattStmt": {}, "\ufeffauthData": auth_data},
        ):
            with self.assertRaises(wpc.WebAuthnError):
                wpc.parse_attestation_object(wpc.encode_cbor(obj), require_attested_credential=False)
        for fmt, stmt in (("\ufeffnone", {"sig": b"\x01"}), ("\ufeffpacked", {})):
            obj = wpc.encode_cbor({"fmt": fmt, "attStmt": stmt, "authData": auth_data})
            parsed = wpc.parse_attestation_object(obj, require_attested_credential=False)
            self.assertEqual(parsed.fmt, fmt)

    def test_der_high_s_normalization_and_rejection(self) -> None:
        r = 0x9A8B7C6D5E4F302112233445566778899AABBCCDDEEFF0011223344556677889
        s_low = 0x112233445566778899AABBCCDDEEFF00112233445566778899AABBCCDDEEFF01
        s_high = wpc.P256_N - s_low
        self.assertLessEqual(s_low, wpc.P256_HALF_N)
        self.assertGreater(s_high, wpc.P256_HALF_N)
        raw_low = r.to_bytes(32, "big") + s_low.to_bytes(32, "big")
        raw_high = r.to_bytes(32, "big") + s_high.to_bytes(32, "big")
        der_low = wpc.es256_raw_to_der(raw_low)
        der_high = wpc.es256_raw_to_der(raw_high)
        self.assertIn(len(der_low), (70, 71, 72))
        self.assertEqual(wpc.es256_der_to_raw(der_low), raw_low)
        self.assertEqual(wpc.es256_der_to_raw(der_low, reject_high_s=True), raw_low)
        self.assertEqual(wpc.es256_der_to_raw(der_high), raw_low)
        with self.assertRaisesRegex(wpc.WebAuthnError, "strict low-s consumer policy"):
            wpc.es256_der_to_raw(der_high, reject_high_s=True)

    def test_der_boundary_and_malformed_signatures(self) -> None:
        min_der = wpc.es256_raw_to_der(ONE + ONE)
        self.assertEqual(min_der, bytes.fromhex("3006020101020101"))
        self.assertEqual(wpc.es256_der_to_raw(min_der), ONE + ONE)
        half_n = ONE + wpc.P256_HALF_N.to_bytes(32, "big")
        der_half_n = wpc.es256_raw_to_der(half_n)
        der_half_n_plus_1 = wpc.es256_raw_to_der(ONE + (wpc.P256_HALF_N + 1).to_bytes(32, "big"))
        self.assertEqual(wpc.es256_der_to_raw(der_half_n, reject_high_s=True), half_n)
        self.assertEqual(wpc.es256_der_to_raw(der_half_n_plus_1), half_n)
        with self.assertRaisesRegex(wpc.WebAuthnError, "strict low-s consumer policy"):
            wpc.es256_der_to_raw(der_half_n_plus_1, reject_high_s=True)
        der_n = bytes.fromhex("022100") + wpc.P256_N.to_bytes(32, "big")
        for bad_der in (
            min_der[:-1], bytes.fromhex("3006020100020101"), bytes.fromhex("3006020101020100"),
            bytes.fromhex("3026") + der_n + bytes.fromhex("020101"),
            bytes.fromhex("3026020101") + der_n,
            bytes.fromhex("3006020180020101"), bytes.fromhex("308106020101020101"),
            bytes.fromhex("300602020001020101"), bytes.fromhex("300702020001020101"),
            bytes.fromhex("300702010102010100"), der_half_n + b"\x00",
            bytes.fromhex("3006020101020201"), bytes.fromhex("3006020101030101"),
            bytes.fromhex("3106020101020101"), bytes.fromhex("300702010102810101"),
            bytes.fromhex("3006020101020000"),
        ):
            with self.subTest(der=bad_der.hex()), self.assertRaises(wpc.WebAuthnError):
                wpc.es256_der_to_raw(bad_der, reject_high_s=False)

    def test_canonical_vectors_cli_and_symlink(self) -> None:
        vectors = wpc.generate_vectors()
        self.assertEqual(vectors["pubKeyCredParams_probe_order"], [-49, -48, -50, -7])
        self.assertEqual([v["name"] for v in vectors["vectors"]], ["ML-DSA-44", "ML-DSA-65", "ML-DSA-87", "ES256"])
        data = (json.dumps(vectors, indent=2) + "\n").encode()
        self.assertEqual(hashlib.sha256(data).hexdigest(), VECTOR_SHA256)
        run = subprocess.run([sys.executable, str(SCRIPT), "--vectors"], capture_output=True, check=True)
        self.assertEqual(run.stdout, data)

        with tempfile.TemporaryDirectory() as tmpdir:
            symlink = Path(tmpdir) / "linked_webauthn_pqc_cose.py"
            symlink.symlink_to(SCRIPT)
            run = subprocess.run([sys.executable, str(symlink), "--vectors"], capture_output=True, check=True)
            self.assertEqual(run.stdout, data)
            invalid = subprocess.run(
                [sys.executable, str(symlink), "--vectors", "--unknown-flag"], capture_output=True, check=False
            )
            self.assertEqual(invalid.returncode, 2)

    def test_live_openssl_ml_dsa_65_cose_round_trip_and_tamper_rejection(self) -> None:
        configured = os.environ.get("OPENSSL")
        openssl = shutil.which(configured or "openssl")
        if openssl is None:
            if configured:
                self.fail("OPENSSL points to an unavailable executable")
            self.skipTest("OpenSSL is unavailable")
        probe = subprocess.run([openssl, "list", "-public-key-algorithms"], capture_output=True, text=True, check=False)
        if "ML-DSA-65" not in probe.stdout and "MLDSA65" not in probe.stdout:
            self.skipTest("OpenSSL does not support ML-DSA-65")
        probe.check_returncode()

        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            sk_pem = tmp / "mldsa65_sk.pem"
            pk_der = tmp / "mldsa65_pk.der"
            reconstructed = tmp / "reconstructed_pk.der"
            signed_payload = tmp / "webauthn_signed_data.bin"
            sig_bin = tmp / "mldsa65.sig"
            tampered_bin = tmp / "mldsa65_tampered.sig"

            subprocess.run(
                [openssl, "genpkey", "-algorithm", "ML-DSA-65", "-out", str(sk_pem)],
                check=True, capture_output=True,
            )
            subprocess.run(
                [openssl, "pkey", "-in", str(sk_pem), "-pubout", "-outform", "DER", "-out", str(pk_der)],
                check=True, capture_output=True,
            )
            pub = wpc.decode_spki_der_ml_dsa(-49, pk_der.read_bytes())
            self.assertEqual(len(pub), 1952)
            auth_data = self._attested(wpc.encode_cose_akp_public_key(-49, pub), count=1)
            pk = wpc.parse_attestation_object(wpc.encode_attestation_object(auth_data)).auth_data.public_key
            self.assertEqual(pk, wpc.ParsedCosePublicKey(7, -49, "ML-DSA-65", pub))
            assert pk is not None
            reconstructed.write_bytes(wpc.encode_spki_der_ml_dsa(pk.alg, pk.pub_bytes))
            self.assertEqual(reconstructed.read_bytes(), pk_der.read_bytes())

            client_data_json = (
                b'{"type":"webauthn.get","challenge":"c2lnbmVkLWNvZGUtY2hhbGxlbmdl",'
                b'"origin":"https://rp.glaux.example"}'
            )
            signed_payload.write_bytes(auth_data + hashlib.sha256(client_data_json).digest())
            subprocess.run(
                [openssl, "pkeyutl", "-sign", "-inkey", str(sk_pem), "-rawin", "-in", str(signed_payload),
                 "-out", str(sig_bin)],
                check=True, capture_output=True,
            )
            sig = bytearray(sig_bin.read_bytes())
            self.assertEqual(len(sig), 3309)
            sig[100] ^= 0x01
            tampered_bin.write_bytes(sig)

            verify = [openssl, "pkeyutl", "-verify", "-pubin", "-keyform", "DER", "-inkey", str(reconstructed),
                      "-rawin", "-in", str(signed_payload), "-sigfile"]
            valid = subprocess.run([*verify, str(sig_bin)], capture_output=True, text=True, check=False)
            self.assertEqual(valid.returncode, 0, valid.stderr)
            invalid = subprocess.run([*verify, str(tampered_bin)], capture_output=True, text=True, check=False)
            self.assertNotEqual(invalid.returncode, 0)


if __name__ == "__main__":
    unittest.main()
