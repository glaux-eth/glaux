# SPDX-License-Identifier: MIT
"""Unit, known-answer and FIPS 205/204 cross-check tests for glaux-pq-seed-v1.

The byte-for-byte comparison with the TypeScript SDK is in ``sdk/test/pqSeed.test.ts``. The two OpenSSL tests
need OpenSSL 3.5 or later (``OPENSSL`` can name the binary) and are skipped without it.
"""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from scripts.tools import glaux_pq_seed as gpq

MODULE_PATH = Path(gpq.__file__).resolve()


def _from_spaced_hex(text: str) -> bytes:
    return bytes.fromhex(text)


def _find_openssl_with_alg(alg_name: str) -> str | None:
    candidates: list[str] = []
    for candidate in (
        os.environ.get("OPENSSL") or "",
        "/opt/homebrew/opt/openssl@3/bin/openssl",
        "/usr/local/opt/openssl@3/bin/openssl",
        shutil.which("openssl") or "",
    ):
        if candidate and candidate not in candidates:
            candidates.append(candidate)

    for binary in candidates:
        if not os.path.isfile(binary) or not os.access(binary, os.X_OK):
            continue
        proc = _run(binary, "list", "-signature-algorithms")
        if proc.returncode == 0 and alg_name in proc.stdout:
            return binary
    return None


def _run(*command: str | Path) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [str(part) for part in command],
        capture_output=True,
        text=True,
        env={**os.environ, "PYTHONDONTWRITEBYTECODE": "1"},
        check=False,
    )


class TestGlauxPqSeed(unittest.TestCase):
    def setUp(self) -> None:
        self.root_a = bytes(range(32))
        self.salt_a = bytes(range(0xA0, 0xB0))

    def test_01_rfc5869_hkdf_sha256_kat(self) -> None:
        # RFC 5869 Appendix A.1 (Test Case 1)
        ikm_1 = bytes([0x0B] * 22)
        salt_1 = _from_spaced_hex("00010203 04050607 08090a0b 0c")
        info_1 = _from_spaced_hex("f0f1f2f3 f4f5f6f7 f8f9")
        expected_prk_1 = _from_spaced_hex(
            "07770936 2c2e32df 0ddc3f0d c47bba63 90b6c73b b50f9c31 22ec844a d7c2b3e5"
        )
        expected_okm_1 = _from_spaced_hex(
            "3cb25f25 faacd57a 90434f64 d0362f2a 2d2d0a90 cf1a5a4c 5db02d56 ecc4c5bf 34007208 d5b88718 5865"
        )
        prk_1 = gpq.hkdf_extract(salt_1, ikm_1)
        okm_1 = gpq.hkdf_expand(prk_1, info_1, 42)
        self.assertEqual(bytes(prk_1), expected_prk_1)
        self.assertEqual(bytes(okm_1), expected_okm_1)

        # RFC 5869 Appendix A.2 (Test Case 2: multi-block 80-octet inputs, 82-octet output)
        ikm_2 = bytes(range(0x50))
        salt_2 = bytes(range(0x60, 0xB0))
        info_2 = bytes(range(0xB0, 0x100))
        expected_prk_2 = _from_spaced_hex(
            "06a6b88c 5853361a 06104c9c eb35b45c ef760014 90467101 4a193f40 c15fc244"
        )
        expected_okm_2 = _from_spaced_hex(
            "b11e398d c80327a1 c8e7f78c 596a4934 4f012eda 2d4efad8 a050cc4c 19afa97c "
            "59045a99 cac78272 71cb41c6 5e590e09 da327560 0c2f09b8 367793a9 aca3db71 "
            "cc30c581 79ec3e87 c14c01d5 c1f3434f 1d87"
        )
        prk_2 = gpq.hkdf_extract(salt_2, ikm_2)
        okm_2 = gpq.hkdf_expand(prk_2, info_2, 82)
        self.assertEqual(bytes(prk_2), expected_prk_2)
        self.assertEqual(bytes(okm_2), expected_okm_2)

        # RFC 5869 Appendix A.3 (Test Case 3: zero-length salt and zero-length info)
        expected_prk_3 = _from_spaced_hex(
            "19ef24a3 2c717b16 7f33a91d 6f648bdf 96596776 afdb6377 ac434c1c 293ccb04"
        )
        expected_okm_3 = _from_spaced_hex(
            "8da4e775 a563c18f 715f802a 063c5a31 b8a11f5c 5ee1879e c3454e5f 3c738d2d 9d201395 faa4b61a 96c8"
        )
        prk_3 = gpq.hkdf_extract(b"", ikm_1)
        okm_3 = gpq.hkdf_expand(prk_3, b"", 42)
        self.assertEqual(bytes(prk_3), expected_prk_3)
        self.assertEqual(bytes(okm_3), expected_okm_3)

    def test_02_deterministic_kat_vectors(self) -> None:
        prk_bip = gpq.derive_master_prk(self.root_a, "bip39", b"")
        self.assertEqual(
            bytes(prk_bip),
            _from_spaced_hex("1fe37fe3 2bf8a3a2 49f21775 bb2bec2c 5aa07edf 49a0bcf1 235bfd8f f54b5cc4"),
        )
        slh_bip = gpq.derive_slh_dsa_128s_seed(prk_bip, 0, 0, 0)
        self.assertEqual(
            bytes(slh_bip),
            _from_spaced_hex(
                "7d1bc479 579d6a84 ab7e363a 461f0c9a 4c27e378 598e68b6 06959125 c82de99e "
                "58b7912f 798caac4 3252240a 1297425f"
            ),
        )
        ml_bip = gpq.derive_ml_dsa_65_seed(prk_bip, 0, 0, 0)
        self.assertEqual(
            bytes(ml_bip),
            _from_spaced_hex("91c75639 9673555c 389680e4 4879a170 0291841b 893f53d7 fdbefcab 7da81519"),
        )
        lean_bip = gpq.derive_leansphincs_seed(prk_bip, 0, 0, 0)
        self.assertEqual(
            bytes(lean_bip),
            _from_spaced_hex("da68100c 9083065c 58cb3c42 fa862b46 56817ba9 858e14ce 8a62a433 b1310f9c"),
        )

        prk_slip_salted = gpq.derive_master_prk(self.root_a, "slip39", self.salt_a)
        self.assertEqual(
            bytes(prk_slip_salted),
            _from_spaced_hex("9291ccaa 0fb2aa1f 3f32faaa 82ce1d02 29a71de0 16ae25c0 43a61bc2 c0b6b4b3"),
        )
        slh_slip = gpq.derive_slh_dsa_128s_seed(prk_slip_salted, 1, 1, 2)
        self.assertEqual(
            bytes(slh_slip),
            _from_spaced_hex(
                "dd385520 17d9451b 556ad2ea 58b45e31 829bde45 34a1e75a 0e7b8344 4307b188 "
                "a512b411 4884a668 ec725113 dcbf1a3f"
            ),
        )

    def test_03_domain_separation_bip39_vs_slip39(self) -> None:
        prk_bip = gpq.derive_master_prk(self.root_a, "bip39", b"")
        prk_slip = gpq.derive_master_prk(self.root_a, "slip39", b"")
        self.assertNotEqual(prk_bip, prk_slip)

        a2_bip = gpq.derive_argon2_salt(self.root_a, "bip39")
        a2_slip = gpq.derive_argon2_salt(self.root_a, "slip39")
        self.assertNotEqual(a2_bip, a2_slip)
        self.assertEqual(len(a2_bip), 32)

        self.assertNotEqual(
            gpq.derive_slh_dsa_128s_seed(prk_bip, 0, 0, 0),
            gpq.derive_slh_dsa_128s_seed(prk_slip, 0, 0, 0),
        )
        self.assertNotEqual(
            gpq.derive_ml_dsa_65_seed(prk_bip, 0, 0, 0),
            gpq.derive_ml_dsa_65_seed(prk_slip, 0, 0, 0),
        )
        self.assertNotEqual(
            gpq.derive_leansphincs_seed(prk_bip, 0, 0, 0),
            gpq.derive_leansphincs_seed(prk_slip, 0, 0, 0),
        )

    def test_04_wallet_salt_binding_isolation(self) -> None:
        salt_flip = bytearray(self.salt_a)
        salt_flip[-1] ^= 0x01
        salt_32 = bytes(range(0xA0, 0xC0))
        root_flip = bytearray(self.root_a)
        root_flip[0] ^= 0x80

        unique_prks = {
            bytes(gpq.derive_master_prk(self.root_a, "bip39", b"")),
            bytes(gpq.derive_master_prk(self.root_a, "bip39", self.salt_a)),
            bytes(gpq.derive_master_prk(self.root_a, "bip39", salt_flip)),
            bytes(gpq.derive_master_prk(self.root_a, "bip39", salt_32)),
            bytes(gpq.derive_master_prk(root_flip, "bip39", self.salt_a)),
        }
        self.assertEqual(len(unique_prks), 5)

    def test_05_slh_split_sk_vs_pk_label_independence(self) -> None:
        prk = gpq.derive_master_prk(self.root_a, "bip39", b"")
        seed_48 = gpq.derive_slh_dsa_128s_seed(prk, 1, 7, 3)
        pk_seed = gpq.derive_slh_dsa_128s_pk_seed(prk, 1, 7, 3)

        self.assertEqual(len(seed_48), 48)
        self.assertEqual(len(pk_seed), 16)
        self.assertEqual(seed_48[32:48], pk_seed)

        # Ensure PK.seed is NOT derived by chaining T(1) -> T(2) under '/sk'
        ctx = gpq._build_context(b"slh-dsa-sha2-128s", 1, 7, 3)
        naive_48 = gpq.hkdf_expand(prk, ctx + b"/sk", 48)
        self.assertEqual(seed_48[0:32], naive_48[0:32])
        self.assertNotEqual(seed_48[32:48], naive_48[32:48])

        # Ensure PK.seed does not match '/sk' halves either
        self.assertNotEqual(seed_48[32:48], seed_48[0:16])
        self.assertNotEqual(seed_48[32:48], seed_48[16:32])

    def test_06_scheme_isolation(self) -> None:
        prk = gpq.derive_master_prk(self.root_a, "bip39", self.salt_a)
        slh = gpq.derive_slh_dsa_128s_seed(prk, 0, 0, 0)
        ml = gpq.derive_ml_dsa_65_seed(prk, 0, 0, 0)
        lean = gpq.derive_leansphincs_seed(prk, 0, 0, 0)

        self.assertEqual(len(slh), 48)
        self.assertEqual(len(ml), 32)
        self.assertEqual(len(lean), 32)
        self.assertEqual(len({bytes(slh[:32]), bytes(ml), bytes(lean)}), 3)

    def test_07_chain_scope_account_and_epoch_isolation(self) -> None:
        prk = gpq.derive_master_prk(self.root_a, "bip39", b"")
        coords = [
            (0, 0, 0),
            (1, 0, 0),
            (11155111, 0, 0),
            (gpq.UINT64_MAX, 0, 0),
            (0, 1, 0),
            (0, gpq.UINT32_MAX, 0),
            (0, 0, 1),
            (0, 0, gpq.UINT32_MAX),
            (1, 2, 3),
            (1, 3, 2),
            (2, 1, 3),
        ]
        for derive in (
            gpq.derive_slh_dsa_128s_seed,
            gpq.derive_ml_dsa_65_seed,
            gpq.derive_leansphincs_seed,
            gpq.derive_leansphincs_60b_seed,
        ):
            with self.subTest(derive=derive.__name__):
                seen = {bytes(derive(prk, scope, account, epoch)) for scope, account, epoch in coords}
                self.assertEqual(len(seen), len(coords))

    def test_08_wrong_length_and_type_rejections(self) -> None:
        # 128-bit (12-word) roots must be rejected (Grover 2^64 is insufficient)
        for bad_length in (0, 16, 31, 33, 48):
            with self.assertRaises(ValueError):
                gpq.derive_master_prk(b"\x01" * bad_length, "bip39", b"")
            with self.assertRaises(ValueError):
                gpq.derive_argon2_salt(b"\x01" * bad_length, "bip39")
        with self.assertRaises(TypeError):
            gpq.derive_master_prk("00" * 16, "bip39", b"")  # type: ignore[arg-type]

        # Invalid source tags
        for bad_tag in ("", "BIP39", "bip32", "raw", "slip-0039"):
            with self.assertRaises(ValueError):
                gpq.derive_master_prk(self.root_a, bad_tag, b"")

        # Short non-empty wallet_salt (< 16 bytes) must be rejected
        for short_len in (1, 4, 6, 15):
            with self.assertRaises(ValueError):
                gpq.derive_master_prk(self.root_a, "bip39", b"x" * short_len)

        # Wrong PRK length
        with self.assertRaises(ValueError):
            gpq.derive_slh_dsa_128s_seed(b"\x00" * 16, 0, 0, 0)
        with self.assertRaises(ValueError):
            gpq.derive_ml_dsa_65_seed(b"\x00" * 33, 0, 0, 0)

        # Range & bool rejections on uint64/uint32 coordinates
        prk = gpq.derive_master_prk(self.root_a, "bip39", b"")
        with self.assertRaises(ValueError):
            gpq.derive_slh_dsa_128s_seed(prk, -1, 0, 0)
        with self.assertRaises(ValueError):
            gpq.derive_slh_dsa_128s_seed(prk, gpq.UINT64_MAX + 1, 0, 0)
        with self.assertRaises(ValueError):
            gpq.derive_slh_dsa_128s_seed(prk, 0, gpq.UINT32_MAX + 1, 0)
        with self.assertRaises(ValueError):
            gpq.derive_slh_dsa_128s_seed(prk, 0, 0, -1)
        with self.assertRaises(TypeError):
            gpq.derive_slh_dsa_128s_seed(prk, True, 0, 0)  # type: ignore[arg-type]
        with self.assertRaises(ValueError):
            gpq.scan_account_gap(prk, 0, gap_limit=0)
        with self.assertRaises(ValueError):
            gpq.scan_account_gap(prk, 0, gap_limit=gpq.MAX_GAP_LIMIT + 1)
        with self.assertRaises(TypeError):
            gpq.scan_account_gap(prk, 0, is_active="not_callable")  # type: ignore[arg-type]

        # HKDF-Expand output length bounds
        for bad_length in (0, -1, 255 * 32 + 1):
            with self.assertRaises(ValueError):
                gpq.hkdf_expand(prk, b"", bad_length)
        with self.assertRaises(TypeError):
            gpq.hkdf_expand(prk, b"", True)
        self.assertEqual(len(gpq.hkdf_expand(prk, b"", 255 * 32)), 255 * 32)

    def test_09_zero_short_pin_backup_policy(self) -> None:
        weak_inputs = (
            "",
            "1234",
            "048291",
            "12345678",
            "123456789012",
            "1234 5678 90",
            "1234-5678-90",
            "1234.5678.9012",
            "1234_5678_9012",
            "------------",
            "\uff11\uff12\uff13\uff14\uff15\uff16\uff17\uff18\uff19\uff10\uff11\uff12",
            "\U0001f510\U0001f511\U0001f389\U0001f680\U0001f48e\U0001f525",
            "abcde       a",
            "short!99",
            "aaaaaaaaaaaa",
            "valid-prefix-\ud800-lone",
        )
        for weak in weak_inputs:
            with self.assertRaises(ValueError, msg=f"expected rejection for {weak!r}"):
                gpq.validate_backup_passphrase(weak)
        with self.assertRaises(TypeError):
            gpq.validate_backup_passphrase(b"correct-horse-battery-staple-92!")  # type: ignore[arg-type]
        gpq.validate_backup_passphrase("correct-horse-battery-staple-92!")
        gpq.validate_backup_passphrase(
            "\U0001f510\U0001f511\U0001f389\U0001f680\U0001f48e\U0001f525"
            "\U0001f30d\U0001f31f\U0001f3af\U0001f9e9\U0001f6e1\U0001f3f0"
        )

    def test_10_zeroize_and_ephemeral_buffer(self) -> None:
        prk = gpq.derive_master_prk(self.root_a, "bip39", b"")
        seed = gpq.derive_slh_dsa_128s_seed(prk, 0, 0, 0)
        self.assertTrue(any(seed))
        gpq.zeroize(seed)
        self.assertEqual(bytes(seed), b"\x00" * 48)

        # Writable memoryview is zeroized in place
        raw = bytearray(b"sensitive-material-buffer")
        gpq.zeroize(memoryview(raw))
        self.assertEqual(bytes(raw), b"\x00" * len(raw))

        # Immutable bytes and read-only memoryview must be rejected
        with self.assertRaises(TypeError):
            gpq.zeroize(b"immutable")  # type: ignore[arg-type]
        with self.assertRaises(TypeError):
            gpq.zeroize(memoryview(b"readonly"))
        with self.assertRaises(TypeError), gpq.ephemeral_buffer(b"immutable"):  # type: ignore[arg-type]
            self.fail("ephemeral_buffer accepted immutable bytes")

        # ephemeral_buffer wipes even on exception
        captured = gpq.derive_ml_dsa_65_seed(prk, 0, 0, 0)
        self.assertTrue(any(captured))
        with self.assertRaises(RuntimeError), gpq.ephemeral_buffer(captured) as buf:
            self.assertEqual(len(buf), 32)
            raise RuntimeError("boom")
        self.assertEqual(bytes(captured), b"\x00" * 32)
        gpq.zeroize(prk)

    def test_11_gap_limit_default_0_to_15(self) -> None:
        prk = gpq.derive_master_prk(self.root_a, "bip39", b"")
        entries = gpq.scan_account_gap(prk, 0, gap_limit=16)
        self.assertEqual(len(entries), 16)
        self.assertEqual(entries, gpq.scan_account_gap(prk, 0))
        self.assertEqual([e["account_idx"] for e in entries], list(range(16)))
        self.assertEqual(len({e["pk_seed_hex"] for e in entries}), 16)

        for idx, entry in enumerate(entries):
            full_seed = gpq.derive_slh_dsa_128s_seed(prk, 0, idx, 0)
            self.assertEqual(entry["pk_seed_hex"], full_seed[32:48].hex())
            self.assertEqual(set(entry), {"chain_scope", "account_idx", "rotation_epoch", "pk_seed_hex"})
            gpq.zeroize(full_seed)

    def test_12_gap_limit_active_recovery_scan_boundary(self) -> None:
        prk = gpq.derive_master_prk(self.root_a, "bip39", b"")

        def scan(active: set[int], gap_limit: int = 16) -> tuple[list[object], list[int]]:
            visited: list[int] = []

            def is_active(entry: dict[str, object]) -> bool:
                idx = int(str(entry["account_idx"]))
                visited.append(idx)
                return idx in active

            found = gpq.scan_account_gap(prk, 0, gap_limit=gap_limit, is_active=is_active)
            return [e["account_idx"] for e in found], visited

        # Empty wallet probes exactly indices 0..15 and stops
        self.assertEqual(scan(set()), ([], list(range(16))))

        # Active at idx=2 and idx=18 (15 empty slots 3..17 -> idx=18 still reached).
        # Active at idx=35 is 16 empty slots after idx=18 (19..34 = 16 empties) -> NOT reached.
        self.assertEqual(scan({2, 18, 35}), ([2, 18], list(range(35))))

        # An always-active predicate stops at the absolute scan bound.
        found, visited = scan(set(range(gpq.MAX_SCAN_TOTAL + 1)), gap_limit=1)
        self.assertEqual(found, list(range(gpq.MAX_SCAN_TOTAL)))
        self.assertEqual(visited, found)

    def test_13_canonical_vector_document(self) -> None:
        document = gpq.build_vectors()
        self.assertEqual(document, gpq.build_vectors())
        self.assertEqual(
            list(document), ["spec", "grover_bound_bits", "root_entropy_bytes", "cases", "gap_scan_default"]
        )
        cases = document["cases"]
        assert isinstance(cases, list)
        by_name = {case["name"]: case for case in cases}
        self.assertEqual(
            list(by_name),
            [
                "bip39_nopw_global_0_0",
                "slip39_nopw_global_0_0",
                "bip39_salted_global_0_0",
                "slip39_salted_mainnet_1_2",
                "bip39_nopw_sepolia_15_0",
                "bip39_passphrase_global_0_0",
            ],
        )
        # The document carries the values pinned in test_02.
        self.assertEqual(
            bytes.fromhex(by_name["bip39_nopw_global_0_0"]["master_prk_hex"]),
            _from_spaced_hex("1fe37fe3 2bf8a3a2 49f21775 bb2bec2c 5aa07edf 49a0bcf1 235bfd8f f54b5cc4"),
        )
        self.assertEqual(
            bytes.fromhex(by_name["slip39_salted_mainnet_1_2"]["master_prk_hex"]),
            _from_spaced_hex("9291ccaa 0fb2aa1f 3f32faaa 82ce1d02 29a71de0 16ae25c0 43a61bc2 c0b6b4b3"),
        )
        # The Sepolia case has the root, source and salt of the first case, so it shares its PRK but not its seeds.
        self.assertEqual(len({case["master_prk_hex"] for case in cases}), 5)
        self.assertEqual(len({case["slh_dsa_128s_seed_hex"] for case in cases}), 6)
        for case in cases:
            with self.subTest(case=case["name"]):
                self.assertEqual(
                    case["slh_sk_seed_hex"] + case["slh_sk_prf_hex"] + case["slh_pk_seed_hex"],
                    case["slh_dsa_128s_seed_hex"],
                )
                self.assertEqual(
                    case["leansphincs_sk_seed_20b_hex"]
                    + case["leansphincs_sk_prf_20b_hex"]
                    + case["leansphincs_pk_seed_20b_hex"],
                    case["leansphincs_keygen_seed_60b_hex"],
                )

    def test_14_python_cli_flags(self) -> None:
        self_test = _run(sys.executable, MODULE_PATH, "--self-test")
        self.assertEqual(self_test.returncode, 0, self_test.stderr)
        self.assertIn("SELF-TEST PASS", self_test.stdout)

        vectors = _run(sys.executable, MODULE_PATH, "--vectors")
        self.assertEqual(vectors.returncode, 0, vectors.stderr)
        self.assertEqual(vectors.stdout, json.dumps(gpq.build_vectors(), indent=2, sort_keys=False) + "\n")
        parsed = json.loads(vectors.stdout)
        self.assertEqual(parsed["spec"], "glaux-pq-v1")
        self.assertEqual(len(parsed["cases"]), 6)
        self.assertEqual(len(parsed["gap_scan_default"]), 16)

        # Self-test must still run and enforce checks under python -O
        optimized = _run(sys.executable, "-O", MODULE_PATH, "--self-test")
        self.assertEqual(optimized.returncode, 0, optimized.stderr)
        self.assertIn("SELF-TEST PASS", optimized.stdout)

        # Unknown flags fail closed with exit code 2, never a silent 0
        self.assertEqual(_run(sys.executable, MODULE_PATH, "--invalid-flag").returncode, 2)

    def _keygen(self, openssl: str, algorithm: str, seed_hex: str, tmp: Path) -> tuple[Path, Path]:
        """Generate twice from one seed, require one public value, and return the signer and public files."""
        signers = (tmp / "signer_a.der", tmp / "signer_b.der")
        publics = (tmp / "pub_a.der", tmp / "pub_b.der")
        for signer, public in zip(signers, publics, strict=True):
            generated = _run(
                openssl, "genpkey", "-algorithm", algorithm, "-pkeyopt", f"hexseed:{seed_hex}",
                "-outform", "DER", "-out", signer,
            )
            self.assertEqual(generated.returncode, 0, generated.stderr)
            exported = _run(
                openssl, "pkey", "-inform", "DER", "-in", signer, "-pubout", "-outform", "DER", "-out", public,
            )
            self.assertEqual(exported.returncode, 0, exported.stderr)
        self.assertEqual(publics[0].read_bytes(), publics[1].read_bytes())
        return signers[0], publics[0]

    def _public_hex(self, openssl: str, public: Path) -> str:
        shown = _run(openssl, "pkey", "-inform", "DER", "-in", public, "-pubin", "-text", "-noout")
        self.assertEqual(shown.returncode, 0, shown.stderr)
        return re.sub(r"[^0-9a-fA-F]", "", shown.stdout.split("pub:", 1)[1]).lower()

    def _check_signature(self, openssl: str, signer: Path, public: Path, tmp: Path, text: bytes, size: int) -> None:
        """Sign `text`, check the signature size, and require that a one-bit change of the text is rejected."""
        message, tampered, signature = tmp / "message.bin", tmp / "tampered.bin", tmp / "signature.bin"
        message.write_bytes(text)
        tampered.write_bytes(text[:-1] + bytes([text[-1] ^ 0x20]))
        signed = _run(
            openssl, "pkeyutl", "-sign", "-keyform", "DER", "-inkey", signer, "-rawin", "-in", message,
            "-out", signature,
        )
        self.assertEqual(signed.returncode, 0, signed.stderr)
        self.assertEqual(signature.stat().st_size, size)

        def verify(path: Path) -> subprocess.CompletedProcess[str]:
            return _run(
                openssl, "pkeyutl", "-verify", "-pubin", "-keyform", "DER", "-inkey", public, "-rawin", "-in", path,
                "-sigfile", signature,
            )

        accepted = verify(message)
        self.assertEqual(accepted.returncode, 0, accepted.stderr)
        self.assertNotEqual(verify(tampered).returncode, 0)

    def test_15_openssl_fips205_slh_dsa_128s_crosscheck(self) -> None:
        openssl_bin = _find_openssl_with_alg("SLH-DSA-SHA2-128s")
        if openssl_bin is None:
            self.skipTest("OpenSSL with SLH-DSA-SHA2-128s support not available")

        with (
            gpq.ephemeral_buffer(gpq.derive_master_prk(self.root_a, "bip39", b"")) as prk,
            gpq.ephemeral_buffer(gpq.derive_slh_dsa_128s_seed(prk, 0, 0, 0)) as seed,
        ):
            seed_hex = seed.hex()
            expected_pk_seed_hex = seed[32:48].hex()

        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            # Deterministic FIPS 205 keygen from glaux-pq-seed-v1 48 B seed
            signer, public = self._keygen(openssl_bin, "SLH-DSA-SHA2-128s", seed_hex, tmp)

            # Verify public key begins with the isolated /pk PK.seed (16 B)
            pub_hex = self._public_hex(openssl_bin, public)
            self.assertEqual(len(pub_hex), 64)  # 32 B = PK.seed[16] || PK.root[16]
            self.assertEqual(pub_hex[:32], expected_pk_seed_hex)

            # Verify expanded 64 B FIPS 205 SK = SK.seed[16] || SK.prf[16] || PK.seed[16] || PK.root[16]
            priv_out = _run(openssl_bin, "pkey", "-inform", "DER", "-in", signer, "-text", "-noout")
            self.assertEqual(priv_out.returncode, 0, priv_out.stderr)
            priv_part = priv_out.stdout.split("priv:", 1)[1].split("pub:", 1)[0]
            priv_hex = re.sub(r"[^0-9a-fA-F]", "", priv_part).lower()
            self.assertEqual(len(priv_hex), 128)  # 64 B expanded SK
            self.assertEqual(priv_hex[:96], seed_hex)
            self.assertEqual(priv_hex[96:], pub_hex[32:])

            # Sign and verify with FIPS 205 SLH-DSA-SHA2-128s (7,856 B signature)
            text = b"glaux-pq-seed-v1 FIPS 205 deterministic signing check"
            self._check_signature(openssl_bin, signer, public, tmp, text, 7856)

    def test_16_openssl_fips204_ml_dsa_65_crosscheck(self) -> None:
        openssl_bin = _find_openssl_with_alg("ML-DSA-65")
        if openssl_bin is None:
            self.skipTest("OpenSSL with ML-DSA-65 support not available")

        with (
            gpq.ephemeral_buffer(gpq.derive_master_prk(self.root_a, "slip39", self.salt_a)) as prk,
            gpq.ephemeral_buffer(gpq.derive_ml_dsa_65_seed(prk, 1, 0, 0)) as xi_seed,
        ):
            seed_hex = xi_seed.hex()

        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            # Deterministic FIPS 204 keygen from 32 B xi seed (1,952 B raw PK)
            signer, public = self._keygen(openssl_bin, "ML-DSA-65", seed_hex, tmp)
            self.assertEqual(len(self._public_hex(openssl_bin, public)), 1952 * 2)
            self._check_signature(openssl_bin, signer, public, tmp, b"glaux-pq-seed-v1 FIPS 204 check", 3309)

    def test_17_passphrase_separator_control_and_bom(self) -> None:
        rejected_cases = [
            "1234,5678,9012",
            "1234+5678+9012",
            "(123)456#7890",
            "1234567890\ufeff1",
            "abcdefghijk\x1f",
            "abcdefghijkl\x00",
            "abcdefghijkl\x7f",
            "abcdefghijkl\x85",
            "\u200b\u200c\u200d\u2060\u2061\u2062\u2063\u2064\u00ad\u061c\u180e\u200e",
            "1234\u200b5678\u200c9012",
            "012345678901\U0001e5f1",
            "\u180b\u180c\u180d\u180f\ufe00\ufe01\ufe02\ufe03\ufe04\ufe05\ufe06\ufe07",
        ]
        accepted_cases = [
            "correct-horse-battery-staple-92!",
            "  correct-horse-battery-staple-92!  ",
            "\u00a0correct-horse-battery-staple-92!\u3000",
            "Kawi \U00011f50\U00011f51\U00011f52\U00011f53 text",
        ]
        for bad in rejected_cases:
            with self.assertRaises(ValueError, msg=f"expected rejection for {bad!r}"):
                gpq.validate_backup_passphrase(bad)
        for good in accepted_cases:
            gpq.validate_backup_passphrase(good)

    def test_18_bip39_passphrase_binding(self) -> None:
        def prk(salt: bytes, passphrase: str) -> bytes:
            return bytes(gpq.derive_master_prk(self.root_a, "bip39", salt, bip39_passphrase=passphrase))

        unique_prks = {
            prk(b"", ""),
            prk(b"", "TREZOR-passphrase-2026"),
            prk(b"", "TREZOR-passphrase-2027"),
            prk(self.salt_a, "TREZOR-passphrase-2026"),
            prk(self.salt_a, ""),
        }
        self.assertEqual(len(unique_prks), 5)
        # NFKD equivalence: NFC e-acute (U+00E9) == NFD e + combining acute (U+0065 U+0301)
        self.assertEqual(prk(b"", "caf\u00e9-passphrase"), prk(b"", "cafe\u0301-passphrase"))

        # Passing bip39_passphrase with slip39 or short wallet_salt must fail closed
        with self.assertRaises(ValueError):
            gpq.derive_master_prk(self.root_a, "slip39", b"", bip39_passphrase="not-allowed-for-slip39")
        with self.assertRaises(ValueError):
            gpq.derive_master_prk(self.root_a, "bip39", b"short", bip39_passphrase="valid-pw")
        with self.assertRaises(ValueError):
            gpq.derive_master_prk(self.root_a, "bip39", b"", bip39_passphrase="lone-\ud800-surrogate")
        # This compatibility character acquired an NFKD mapping after Unicode 15.0.
        with self.assertRaisesRegex(ValueError, "outside Unicode 15.0"):
            gpq.derive_master_prk(self.root_a, "bip39", bip39_passphrase="later-\U0001ccd6")
        with self.assertRaises(TypeError):
            gpq.derive_master_prk(self.root_a, "bip39", b"", bip39_passphrase=None)  # type: ignore[arg-type]

    def test_19_leansphincs_3x20b_keygen_split_isolation(self) -> None:
        prk = gpq.derive_master_prk(self.root_a, "bip39", b"")
        sk_seed, sk_prf, pk_seed = gpq.derive_leansphincs_keygen_seeds(prk, 1, 3, 2)
        pk_only = gpq.derive_leansphincs_pk_seed(prk, 1, 3, 2)
        seed_60 = gpq.derive_leansphincs_60b_seed(prk, 1, 3, 2)
        master_32 = gpq.derive_leansphincs_seed(prk, 1, 3, 2)

        self.assertEqual(len(sk_seed), 20)
        self.assertEqual(len(sk_prf), 20)
        self.assertEqual(len(pk_seed), 20)
        self.assertEqual(len(seed_60), 60)
        self.assertEqual(len(master_32), 32)
        self.assertEqual(pk_seed, pk_only)
        self.assertEqual(bytes(seed_60), bytes(sk_seed + sk_prf + pk_seed))
        # All 3 components and master_32[:20] must be pairwise distinct (domain-separated)
        self.assertEqual(
            len({bytes(sk_seed), bytes(sk_prf), bytes(pk_seed), bytes(master_32[:20])}),
            4,
        )

        # Must not chain from naive 60-byte /sk expansion
        ctx = gpq._build_context(b"lean-sphincs-160", 1, 3, 2)
        naive_60 = gpq.hkdf_expand(prk, ctx + b"/sk", 60)
        self.assertNotEqual(bytes(seed_60), bytes(naive_60))
        self.assertNotEqual(bytes(pk_seed), bytes(naive_60[40:60]))

        for buf in (prk, sk_seed, sk_prf, pk_seed, pk_only, seed_60, master_32, naive_60):
            gpq.zeroize(buf)

    def test_20_gap_scan_rejects_an_awaitable(self) -> None:
        async def inactive() -> bool:
            return False

        prk = gpq.derive_master_prk(self.root_a, "bip39")
        pending = inactive()
        try:
            with self.assertRaisesRegex(TypeError, "must be synchronous"):
                gpq.scan_account_gap(prk, 0, 1, is_active=lambda _: pending)  # type: ignore[arg-type]
        finally:
            pending.close()
        with self.assertRaisesRegex(TypeError, "must return a boolean"):
            gpq.scan_account_gap(prk, 0, 1, is_active=lambda _: 1)  # type: ignore[arg-type,return-value]


if __name__ == "__main__":
    unittest.main()
