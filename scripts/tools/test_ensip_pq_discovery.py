# SPDX-License-Identifier: MIT
"""Known-answer and adversarial tests of the ENSIP-5 PQ discovery reference.

`sdk/test/ensipPqDiscovery.test.ts` compares the TypeScript SDK with the
`--vectors` output of this implementation byte for byte.
"""

from __future__ import annotations

import contextlib
import hashlib
import hmac
import io
import json
import subprocess
import sys
import unittest
from dataclasses import replace

from scripts.tools import ensip_pq_discovery as discovery
from scripts.tools.ensip_pq_discovery import (
    FLAG_CCIP_SINGLE_BLOB,
    FLAG_GENERIC,
    MAX_SAFE_UINT,
    SINGLE_BLOB_SCHEMA,
    DiscoveryError,
    EnvelopeAuthError,
    GuardianTopologyLeakError,
    OnChainAccountState,
    OnChainMismatchError,
    ParsedEnsip5Records,
    build_aad,
    generate_parity_vectors,
    open_envelope,
    parse_ensip5_records,
    seal_ccip_single_blob,
    seal_envelope,
    validate_ccip_gateway_url,
    verify_against_onchain_state,
    verify_ccip_read_response,
)

SLH = "slh-dsa-sha2-128s:v1"
QUORUM = "erc8569-quorum:0xcf61b5e4"
LEAN = "leansphincs-160:v1"


def reference_envelope(shared: bytes, nonce: bytes, aad: bytes, plaintext: bytes, flags: int) -> bytes:
    """Rebuild an envelope from its specification, without the implementation under test."""
    enc = hmac.new(shared, b"glaux.ensip5.enc.v1" + nonce, hashlib.sha256).digest()
    mac = hmac.new(shared, b"glaux.ensip5.mac.v1" + nonce, hashlib.sha256).digest()
    blocks = (len(plaintext) + 31) // 32
    stream = b"".join(hashlib.sha256(enc + nonce + i.to_bytes(4, "big")).digest() for i in range(blocks))
    ciphertext = bytes(p ^ s for p, s in zip(plaintext, stream, strict=False))
    header = b"GPQD" + bytes([1, flags]) + nonce + len(plaintext).to_bytes(4, "big")
    signed = b"glaux.ensip5.tag.v1" + len(aad).to_bytes(4, "big") + aad + header + ciphertext
    return header + ciphertext + hmac.new(mac, signed, hashlib.sha256).digest()


class TestEnsipPqDiscovery(unittest.TestCase):
    """Verify ENSIP-5 PQ discovery parsing, AEAD binding, privacy, and fail-closed cross-checks."""

    def setUp(self) -> None:
        self.key = bytes.fromhex("0123456789abcdef" * 4)
        self.nonce = bytes.fromhex("a0a1a2a3a4a5a6a7b0b1b2b3b4b5b6b7")
        self.chain_id = 11155111
        self.account = "0x1111111111111111111111111111111111111111"
        self.verifier = "0x2222222222222222222222222222222222222222"
        self.recovery_mod = "0x3333333333333333333333333333333333333333"
        self.owner = "0x4444444444444444444444444444444444444444"
        self.ens_node = "0x" + "55" * 32
        self.slh_root = "0x" + "aa" * 32
        self.erc8569_root = "0x" + "bb" * 32
        self.lean_root = "0x" + "cc" * 40

    def _base_state(self, **overrides: object) -> OnChainAccountState:
        kwargs: dict[str, object] = {
            "chain_id": self.chain_id,
            "account_address": self.account,
            "ens_node": self.ens_node,
            "ens_owner": self.owner,
            "ens_expected_owner": self.owner,
            "pq_root": self.slh_root,
            "pq_scheme": SLH,
            "verifier_address": self.verifier,
            "recovery_module": self.recovery_mod,
        }
        kwargs.update(overrides)
        return OnChainAccountState(**kwargs)  # type: ignore[arg-type]

    def _seal(self, hint: dict[str, object], **overrides: object) -> bytes:
        kwargs: dict[str, object] = {
            "chain_id": self.chain_id,
            "account_address": self.account,
            "pq_root": self.slh_root,
            "ens_node": self.ens_node,
            "scheme": SLH,
            "recovery_hint": hint,
            "nonce": self.nonce,
        }
        kwargs.update(overrides)
        return seal_ccip_single_blob(self.key, **kwargs)  # type: ignore[arg-type]

    def _seal_quorum(self, hint: dict[str, object], **overrides: object) -> bytes:
        return self._seal(hint, pq_root=self.erc8569_root, scheme=QUORUM, **overrides)

    def _verify(self, response: object, **overrides: object) -> dict[str, object]:
        kwargs: dict[str, object] = {
            "expected_chain_id": self.chain_id,
            "expected_account": self.account,
            "expected_pq_root": self.slh_root,
            "expected_ens_node": self.ens_node,
            "expected_scheme": SLH,
        }
        kwargs.update(overrides)
        return verify_ccip_read_response(response, self.key, **kwargs)  # type: ignore[arg-type]

    def _verify_quorum(self, response: object, **overrides: object) -> dict[str, object]:
        return self._verify(response, expected_pq_root=self.erc8569_root, expected_scheme=QUORUM, **overrides)

    def _craft(self, payload: object, pq_root: str) -> dict[str, object]:
        """Return a response that authenticates but carries an arbitrary JSON payload."""
        aad = build_aad(self.chain_id, self.account, pq_root, self.ens_node)
        text = json.dumps(payload).encode("utf-8")
        blob = seal_envelope(self.key, text, aad, nonce=self.nonce, flags=FLAG_CCIP_SINGLE_BLOB)
        return {"blobCount": 1, "blobHex": "0x" + blob.hex()}

    def _slh_payload(self, **overrides: object) -> dict[str, object]:
        payload: dict[str, object] = {
            "schema": SINGLE_BLOB_SCHEMA,
            "chainId": self.chain_id,
            "account": self.account,
            "pqRoot": self.slh_root,
            "ensNode": self.ens_node,
            "scheme": SLH,
            "issuedAt": 0,
            "expiresAt": 0,
            "recoveryHint": {},
        }
        payload.update(overrides)
        return payload

    def _slh_payload_text(self, hint_json: str, chain_id: int | None = None) -> bytes:
        """Return the exact canonical plaintext of an SLH-DSA blob without timestamps."""
        cid = self.chain_id if chain_id is None else chain_id
        return (
            f'{{"account":"{self.account}","chainId":{cid},"ensNode":"{self.ens_node}","expiresAt":0,"issuedAt":0,'
            f'"pqRoot":"{self.slh_root}","recoveryHint":{hint_json},"schema":"ensip5-pq-single-blob/v1",'
            f'"scheme":"{SLH}"}}'
        ).encode("ascii")

    def _assert_blob_is(self, blob: bytes, plaintext: bytes, chain_id: int | None = None) -> None:
        cid = self.chain_id if chain_id is None else chain_id
        aad = build_aad(cid, self.account, self.slh_root, self.ens_node)
        self.assertEqual(open_envelope(self.key, blob, aad), (plaintext, FLAG_CCIP_SINGLE_BLOB))
        self.assertEqual(blob, reference_envelope(self.key, self.nonce, aad, plaintext, FLAG_CCIP_SINGLE_BLOB))

    def _slh_records(self, **overrides: str) -> dict[str, str]:
        records = {"pq.scheme": SLH, "pq.root": self.slh_root}
        records.update({name.replace("_", ".", 1): value for name, value in overrides.items()})
        return records

    def _slh_eip155(self) -> ParsedEnsip5Records:
        return parse_ensip5_records(self._slh_records(pq_recovery=f"eip155:{self.chain_id}:{self.recovery_mod}"))

    def test_01_valid_slh_dsa_32b_discovery_and_onchain_match(self) -> None:
        parsed = parse_ensip5_records(
            {
                "pq.scheme": SLH,
                "pq.root": self.slh_root.upper().replace("0X", "0x"),
                "pq.recovery": f"eip155:{self.chain_id}:{self.recovery_mod}",
            }
        )
        result = verify_against_onchain_state(parsed, self._base_state())
        self.assertTrue(result["verified"])
        self.assertEqual(result["authoritativeSource"], "onchain_state")
        self.assertFalse(result["ensDiscoveryTrusted"])
        self.assertEqual(result["pqRoot"], self.slh_root)
        self.assertEqual(result["recoveryMode"], "eip155")

    def test_02_valid_leansphincs_160_40b_root_without_recovery(self) -> None:
        parsed = parse_ensip5_records({"pq.scheme": LEAN, "pq.root": self.lean_root})
        self.assertEqual(parsed.root_bytes_len, 40)
        result = verify_against_onchain_state(
            parsed,
            self._base_state(pq_root=self.lean_root, pq_scheme=LEAN, recovery_module=None),
        )
        self.assertTrue(result["verified"])
        self.assertEqual(result["recoveryMode"], "none")
        self.assertIsNone(result["recoveryModule"])

    def test_03_rejects_wrong_root_length_for_scheme(self) -> None:
        with self.assertRaises(DiscoveryError) as ctx1:
            parse_ensip5_records({"pq.scheme": SLH, "pq.root": self.lean_root})
        self.assertEqual(ctx1.exception.code, "INVALID_PQ_ROOT")

        with self.assertRaises(DiscoveryError) as ctx2:
            parse_ensip5_records({"pq.scheme": LEAN, "pq.root": self.slh_root})
        self.assertEqual(ctx2.exception.code, "INVALID_PQ_ROOT")

    def test_04_rejects_all_zero_pq_root(self) -> None:
        with self.assertRaises(DiscoveryError) as ctx:
            parse_ensip5_records({"pq.scheme": SLH, "pq.root": "0x" + "00" * 32})
        self.assertEqual(ctx.exception.code, "ZERO_PQ_ROOT")

    def test_05_compromised_ens_resolver_spoofing_pq_root_fails_closed(self) -> None:
        parsed = parse_ensip5_records(
            {
                "pq.scheme": SLH,
                "pq.root": "0x" + "de" * 32,
                "pq.recovery": f"eip155:{self.chain_id}:{self.recovery_mod}",
            }
        )
        with self.assertRaises(OnChainMismatchError) as ctx:
            verify_against_onchain_state(parsed, self._base_state())
        self.assertEqual(ctx.exception.code, "PQ_ROOT_MISMATCH")

    def test_06_rejects_classical_scheme_downgrade_ecdsa_and_p256(self) -> None:
        for downgraded in ("ecdsa", "secp256k1:v1", "p256", "webauthn:v1", "rsa-dkim"):
            with self.assertRaises(DiscoveryError) as ctx:
                parse_ensip5_records({"pq.scheme": downgraded, "pq.root": self.slh_root})
            self.assertEqual(ctx.exception.code, "SCHEME_DOWNGRADE")

    def test_07_rejects_pq_scheme_mismatch_against_onchain_state(self) -> None:
        parsed = parse_ensip5_records(
            {
                "pq.scheme": SLH,
                "pq.root": self.erc8569_root,
                "pq.recovery": f"eip155:{self.chain_id}:{self.recovery_mod}",
            }
        )
        with self.assertRaises(OnChainMismatchError) as ctx:
            verify_against_onchain_state(parsed, self._base_state(pq_scheme=QUORUM, pq_root=self.erc8569_root))
        self.assertEqual(ctx.exception.code, "SCHEME_MISMATCH")

    def test_08_rejects_recovery_module_spoof_wrong_chain_and_stripping(self) -> None:
        parsed_bad_mod = parse_ensip5_records(
            self._slh_records(pq_recovery=f"eip155:{self.chain_id}:0x9999999999999999999999999999999999999999")
        )
        with self.assertRaises(OnChainMismatchError) as ctx1:
            verify_against_onchain_state(parsed_bad_mod, self._base_state())
        self.assertEqual(ctx1.exception.code, "RECOVERY_MODULE_MISMATCH")

        parsed_bad_chain = parse_ensip5_records(self._slh_records(pq_recovery=f"eip155:1:{self.recovery_mod}"))
        with self.assertRaises(OnChainMismatchError) as ctx2:
            verify_against_onchain_state(parsed_bad_chain, self._base_state())
        self.assertEqual(ctx2.exception.code, "RECOVERY_CHAIN_MISMATCH")

        parsed_stripped = parse_ensip5_records(self._slh_records())
        with self.assertRaises(OnChainMismatchError) as ctx3:
            verify_against_onchain_state(parsed_stripped, self._base_state())
        self.assertEqual(ctx3.exception.code, "RECOVERY_MISSING_IN_ENS")

    def test_09_rejects_expired_or_transferred_ens_name(self) -> None:
        parsed = self._slh_eip155()
        with self.assertRaises(OnChainMismatchError) as ctx1:
            verify_against_onchain_state(parsed, self._base_state(ens_expired=True))
        self.assertEqual(ctx1.exception.code, "ENS_NAME_EXPIRED")

        with self.assertRaises(OnChainMismatchError) as ctx2:
            verify_against_onchain_state(
                parsed,
                self._base_state(ens_owner="0x8888888888888888888888888888888888888888"),
            )
        self.assertEqual(ctx2.exception.code, "ENS_NAME_TRANSFERRED")

    def test_10_aead_envelope_rejects_wrong_chain_account_root_or_node_replay(self) -> None:
        aad_ok = build_aad(self.chain_id, self.account, self.slh_root, self.ens_node)
        env = seal_envelope(self.key, b"secret-recovery-blob", aad_ok, nonce=self.nonce)
        pt, flags = open_envelope(self.key, env, aad_ok, expected_flags=FLAG_GENERIC)
        self.assertEqual(pt, b"secret-recovery-blob")
        self.assertEqual(flags, FLAG_GENERIC)

        replayed_aads = [
            build_aad(1, self.account, self.slh_root, self.ens_node),
            build_aad(self.chain_id, "0x7777777777777777777777777777777777777777", self.slh_root, self.ens_node),
            build_aad(self.chain_id, self.account, "0x" + "ef" * 32, self.ens_node),
            build_aad(self.chain_id, self.account, self.slh_root, "0x" + "66" * 32),
        ]
        for bad_aad in replayed_aads:
            with self.assertRaises(EnvelopeAuthError) as ctx:
                open_envelope(self.key, env, bad_aad, expected_flags=FLAG_GENERIC)
            self.assertEqual(ctx.exception.code, "TAG_VERIFICATION_FAILED")

    def test_11_single_blob_ccip_read_roundtrip_and_tamper_rejection(self) -> None:
        blob = self._seal_quorum(
            {"recoveryModule": self.recovery_mod, "ciphertextRef": "0x" + "12" * 32},
            issued_at=1798000000,
            expires_at=1800000000,
        )
        blob_sha = "0x" + hashlib.sha256(blob).hexdigest()
        parsed = parse_ensip5_records(
            {
                "pq.scheme": QUORUM,
                "pq.root": self.erc8569_root,
                "pq.recovery": f"ccip-blob:v1:sha256={blob_sha}",
                "pq.ccip_blob": "0x" + blob.hex(),
            }
        )
        res = verify_against_onchain_state(
            parsed,
            self._base_state(pq_scheme=QUORUM, pq_root=self.erc8569_root, allowed_ccip_blob_hash=blob_sha),
            ccip_envelope_key=self.key,
            ccip_gateway_url="https://ccip.example.invalid/v1/blob",
            now=1799000000,
        )
        self.assertTrue(res["verified"])
        self.assertTrue(res["ccipVerified"])

        # Flip 1 bit in ciphertext body -> tag verification must fail closed.
        tampered = bytearray(blob)
        tampered[30] ^= 0x01
        with self.assertRaises(EnvelopeAuthError) as ctx_tamper:
            self._verify_quorum(
                {
                    "blobCount": 1,
                    "gatewayUrl": "https://ccip.example.invalid/v1/blob",
                    "blobHex": "0x" + bytes(tampered).hex(),
                },
                now=1799000000,
            )
        self.assertEqual(ctx_tamper.exception.code, "TAG_VERIFICATION_FAILED")

    def test_12_ccip_blob_rejects_expired_hint_and_missing_key(self) -> None:
        blob = self._seal_quorum(
            {"recoveryModule": self.recovery_mod}, issued_at=1798000000, expires_at=1799000000
        )
        blob_sha = "0x" + hashlib.sha256(blob).hexdigest()
        parsed = parse_ensip5_records(
            {
                "pq.scheme": QUORUM,
                "pq.root": self.erc8569_root,
                "pq.recovery": f"ccip-blob:v1:sha256={blob_sha}",
                "pq.ccip_blob": "0x" + blob.hex(),
            }
        )
        state = self._base_state(pq_scheme=QUORUM, pq_root=self.erc8569_root)

        with self.assertRaises(OnChainMismatchError) as ctx_nokey:
            verify_against_onchain_state(parsed, state)
        self.assertEqual(ctx_nokey.exception.code, "MISSING_CCIP_KEY")

        with self.assertRaises(OnChainMismatchError) as ctx_exp:
            verify_against_onchain_state(parsed, state, ccip_envelope_key=self.key, now=1799000000)
        self.assertEqual(ctx_exp.exception.code, "CCIP_BLOB_EXPIRED")

    def test_13_rejects_guardian_topology_leakage_in_records_and_gateway_urls(self) -> None:
        leaky_records = [
            f"{self.account},{self.recovery_mod}",
            f'["{self.account}","{self.recovery_mod}"]',
            self.recovery_mod,
            "guardians=2-of-3",
            "https://gateway.example.invalid/guardian/0",
            "mailto:recovery@example.invalid",
        ]
        for bad_recovery in leaky_records:
            with self.assertRaises(GuardianTopologyLeakError):
                parse_ensip5_records(self._slh_records(pq_recovery=bad_recovery))

        leaky_urls = [
            "https://ccip.example.invalid/v1/guardian/1",
            "https://ccip.example.invalid/v1/blob?guardian=0",
            f"https://ccip.example.invalid/v1/{self.recovery_mod}",
            "https://ccip.example.invalid/v1/lookup/{id}",
        ]
        for bad_url in leaky_urls:
            with self.assertRaises(GuardianTopologyLeakError):
                validate_ccip_gateway_url(bad_url)

        # Multi-blob CCIP response rejected as topology leak.
        with self.assertRaises(GuardianTopologyLeakError):
            self._verify({"blobCount": 2, "blobs": ["0x00", "0x01"]})

    def test_14_rejects_generic_envelope_replayed_as_ccip_single_blob(self) -> None:
        aad = build_aad(self.chain_id, self.account, self.slh_root, self.ens_node)
        generic = seal_envelope(
            self.key,
            b'{"schema":"ensip5-pq-single-blob/v1"}',
            aad,
            nonce=self.nonce,
            flags=FLAG_GENERIC,
        )
        with self.assertRaises(EnvelopeAuthError) as ctx:
            open_envelope(self.key, generic, aad, expected_flags=FLAG_CCIP_SINGLE_BLOB)
        self.assertEqual(ctx.exception.code, "FLAGS_MISMATCH")

    def test_15_canonical_vectors_match_the_specification_and_the_cli(self) -> None:
        vectors = generate_parity_vectors()
        domain = b"glaux.ensip5.pq-discovery.aad.v1"
        chain_and_account = "0000000000aa36a7" + "11" * 20
        aad_slh = domain + bytes.fromhex(chain_and_account + "0020" + "aa" * 32 + "55" * 32)
        aad_quorum = domain + bytes.fromhex(chain_and_account + "0020" + "bb" * 32 + "55" * 32)
        aad_lean = domain + bytes.fromhex(chain_and_account + "0028" + "cc" * 40 + "55" * 32)
        self.assertEqual(vectors["aadSlhHex"], "0x" + aad_slh.hex())
        self.assertEqual(vectors["aadLeanHex"], "0x" + aad_lean.hex())

        generic = reference_envelope(self.key, self.nonce, aad_slh, b'{"hint":"opaque-v1"}', 0)
        self.assertEqual(vectors["genericEnvelopeHex"], "0x" + generic.hex())
        payload = (
            f'{{"account":"{self.account}","chainId":11155111,"ensNode":"{self.ens_node}","expiresAt":1800000000,'
            f'"issuedAt":1798000000,"pqRoot":"{self.erc8569_root}","recoveryHint":{{"recoveryModule":'
            f'"{self.recovery_mod}","sealedBundleDigest":"0x{"77" * 32}"}},"schema":"ensip5-pq-single-blob/v1",'
            f'"scheme":"{QUORUM}"}}'
        ).encode("ascii")
        blob = reference_envelope(self.key, self.nonce, aad_quorum, payload, 1)
        self.assertEqual(vectors["ccipBlobHex"], "0x" + blob.hex())
        self.assertEqual(vectors["ccipBlobSha256"], "0x" + hashlib.sha256(blob).hexdigest())

        common = {
            "verified": True,
            "authoritativeSource": "onchain_state",
            "ensDiscoveryTrusted": False,
            "chainId": 11155111,
            "account": self.account,
            "ensNode": self.ens_node,
            "verifier": self.verifier,
        }
        self.assertEqual(
            vectors["verifiedSlh"],
            {**common, "scheme": SLH, "pqRoot": self.slh_root, "recoveryMode": "eip155",
             "recoveryModule": self.recovery_mod, "ccipVerified": False},
        )
        self.assertEqual(
            vectors["verifiedCcip"],
            {**common, "scheme": QUORUM, "pqRoot": self.erc8569_root, "recoveryMode": "ccip_blob",
             "recoveryModule": self.recovery_mod, "ccipVerified": True},
        )
        self.assertEqual(
            vectors["verifiedLean"],
            {**common, "scheme": LEAN, "pqRoot": self.lean_root, "recoveryMode": "none",
             "recoveryModule": None, "ccipVerified": False},
        )
        self.assertEqual(
            vectors["negativeCodes"],
            {
                "schemeDowngrade": "SCHEME_DOWNGRADE",
                "guardianLeakList": "GUARDIAN_TOPOLOGY_LEAK",
                "spoofedRoot": "PQ_ROOT_MISMATCH",
                "wrongChainAad": "TAG_VERIFICATION_FAILED",
                "ccipBlobDowngradeStripped": "CCIP_BLOB_REQUIRED",
                "percentEncodedGatewayLeak": "GUARDIAN_TOPOLOGY_LEAK",
                "missingTimestampExpiringBlob": "MISSING_TIMESTAMP",
                "unsafeChainIdOverflow": "INVALID_CHAIN_ID",
            },
        )

        script = discovery.__file__
        good = subprocess.run([sys.executable, "-B", script, "--vectors"], capture_output=True, text=True, check=True)
        self.assertEqual(good.stdout, json.dumps(vectors, sort_keys=True, indent=2) + "\n")
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            self.assertEqual(discovery.main(["--invalid"]), 2)
        self.assertEqual(out.getvalue(), "")
        self.assertIn("--vectors", err.getvalue())

    def test_16_rejects_ccip_blob_downgrade_or_stripping_when_onchain_pins_hash(self) -> None:
        pinned_hash = "0x" + "ab" * 32
        # Downgrade attack: on-chain pins allowed_ccip_blob_hash, ENS downgrades pq.recovery to eip155
        with self.assertRaises(OnChainMismatchError) as ctx1:
            verify_against_onchain_state(self._slh_eip155(), self._base_state(allowed_ccip_blob_hash=pinned_hash))
        self.assertEqual(ctx1.exception.code, "CCIP_BLOB_REQUIRED")

        # Stripping attack: on-chain has recovery_module=None + allowed_ccip_blob_hash, ENS omits pq.recovery
        with self.assertRaises(OnChainMismatchError) as ctx2:
            verify_against_onchain_state(
                parse_ensip5_records(self._slh_records()),
                self._base_state(recovery_module=None, allowed_ccip_blob_hash=pinned_hash),
            )
        self.assertEqual(ctx2.exception.code, "CCIP_BLOB_REQUIRED")

    def test_17_rejects_unsafe_chain_id_overflow_and_prevents_ieee754_collision(self) -> None:
        for bad_cid in (0, -1, True, 1 << 53, (1 << 53) + 1, (1 << 64) - 1):
            with self.assertRaises(DiscoveryError) as ctx:
                build_aad(bad_cid, self.account, self.slh_root, self.ens_node)  # type: ignore[arg-type]
            self.assertEqual(ctx.exception.code, "INVALID_CHAIN_ID")

        with self.assertRaises(DiscoveryError) as ctx_rec:
            parse_ensip5_records(self._slh_records(pq_recovery=f"eip155:{(1 << 53) + 1}:{self.recovery_mod}"))
        self.assertEqual(ctx_rec.exception.code, "INVALID_CHAIN_ID")

        # MAX_SAFE_UINT (2^53 - 1) is sealed without precision loss.
        blob_max = self._seal({"recoveryModule": self.recovery_mod}, chain_id=MAX_SAFE_UINT)
        plaintext = self._slh_payload_text(f'{{"recoveryModule":"{self.recovery_mod}"}}', chain_id=9007199254740991)
        self._assert_blob_is(blob_max, plaintext, chain_id=9007199254740991)

    def test_18_ccip_expiry_rejects_missing_now_bad_now_and_negative_timestamps(self) -> None:
        blob = self._seal_quorum(
            {"recoveryModule": self.recovery_mod}, issued_at=1798000000, expires_at=1799000000
        )
        response = {"blobCount": 1, "blobHex": "0x" + blob.hex()}

        # Omitting `now` on an expiring blob must fail closed with MISSING_TIMESTAMP
        with self.assertRaises(OnChainMismatchError) as ctx_missing_now:
            self._verify_quorum(response, now=None)
        self.assertEqual(ctx_missing_now.exception.code, "MISSING_TIMESTAMP")

        for bad_now in (-1, True, float("nan")):
            with self.assertRaises(DiscoveryError) as ctx_bad_now:
                self._verify_quorum(response, now=bad_now)
            self.assertEqual(ctx_bad_now.exception.code, "INVALID_TIMESTAMP")

        # Payloads with a negative expiresAt, expiresAt <= issuedAt, a null recoveryHint, or a bool chainId
        hint = {"recoveryModule": self.recovery_mod}
        malformed_payloads: list[dict[str, object]] = [
            {"issuedAt": 100, "expiresAt": -1, "recoveryHint": hint},
            {"issuedAt": 200, "expiresAt": 100, "recoveryHint": hint},
            {"recoveryHint": None},
            {"chainId": True},
        ]
        for changes in malformed_payloads:
            payload = self._slh_payload(pqRoot=self.erc8569_root, scheme=QUORUM)
            payload.update(changes)
            with self.assertRaises(EnvelopeAuthError) as ctx_mal:
                self._verify_quorum(self._craft(payload, self.erc8569_root), now=150)
            self.assertEqual(ctx_mal.exception.code, "MALFORMED_PAYLOAD")

    def test_19_blocks_percent_encoded_0x_stripped_numeric_and_record_key_topology_leaks(self) -> None:
        evasion_urls = [
            "https://ccip.example.invalid/v1/%67uardian/0",
            "https://ccip.example.invalid/v1/%2567uardian",
            f"https://ccip.example.invalid/v1/%30x{self.recovery_mod[2:]}",
            f"https://ccip.example.invalid/v1/{self.recovery_mod[2:]}",
            "https://ccip.example.invalid/v1/blob/0",
            "https://ccip.example.invalid/v1/blob?",
            "https://ccip.example.invalid/v1/blob#",
        ]
        for bad_url in evasion_urls:
            with self.assertRaises(GuardianTopologyLeakError):
                validate_ccip_gateway_url(bad_url)

        malformed_urls = [
            " https://ccip.example.invalid/v1/blob",
            "https://@ccip.example.invalid/v1/blob",
            "https://ccip.example.invalid:99999/v1/blob",
            "https://ccip.example.invalid/v1/%ZZ",
        ]
        for bad_url in malformed_urls:
            with self.assertRaises(DiscoveryError) as ctx_url:
                validate_ccip_gateway_url(bad_url)
            self.assertEqual(ctx_url.exception.code, "INVALID_GATEWAY_URL")

        # Extra ENSIP-5 record keys leaking guardian topology or unknown pq.* keys
        with self.assertRaises(GuardianTopologyLeakError):
            parse_ensip5_records(self._slh_records(pq_guardians=self.account))
        with self.assertRaises(DiscoveryError) as ctx_unk:
            parse_ensip5_records(self._slh_records(pq_extra="unexpected"))
        self.assertEqual(ctx_unk.exception.code, "UNSUPPORTED_PQ_RECORD")

        # Generic flag envelope stuffed into pq.ccip_blob must be rejected at parse time
        aad = build_aad(self.chain_id, self.account, self.slh_root, self.ens_node)
        generic_env = seal_envelope(self.key, b"{}", aad, nonce=self.nonce, flags=FLAG_GENERIC)
        gen_sha = "0x" + hashlib.sha256(generic_env).hexdigest()
        with self.assertRaises(DiscoveryError) as ctx_gen:
            parse_ensip5_records(
                self._slh_records(
                    pq_recovery=f"ccip-blob:v1:sha256={gen_sha}",
                    pq_ccip_blob="0x" + generic_env.hex(),
                )
            )
        self.assertEqual(ctx_gen.exception.code, "INVALID_CCIP_BLOB")

        # Extra unencrypted response fields, bool/None blobCount, or guardian lists in recoveryHint
        for bad_resp in (
            {"blobCount": 1, "blobHex": "0x00", "guardianCount": 3},
            {"blobCount": True, "blobHex": "0x00"},
            {"blobCount": None, "blobHex": "0x00"},
        ):
            with self.assertRaises(GuardianTopologyLeakError):
                self._verify(bad_resp)

        with self.assertRaises(GuardianTopologyLeakError):
            self._seal({"recoveryModule": self.recovery_mod, "items": [self.account, self.owner]})

    def test_20_non_ascii_canonical_json_proto_safety_and_recovery_chain(self) -> None:
        blob = self._seal(
            {
                "recoveryModule": self.recovery_mod,
                "label": "caf\u00e9-\U0001f989",
                "del\u007fkey": "del\u007fvalue",  # U+007F must be escaped identically in Python and TypeScript
                "__proto__": {"tag": "safe"},
            }
        )
        hint_json = (
            '{"__proto__":{"tag":"safe"},"del\\u007fkey":"del\\u007fvalue","label":"caf\\u00e9-\\ud83e\\udd89",'
            f'"recoveryModule":"{self.recovery_mod}"}}'
        )
        self._assert_blob_is(blob, self._slh_payload_text(hint_json))

        # Non-ASCII text, or a lone surrogate that UTF-8 cannot encode, in the account field gives a typed mismatch
        for suffix in ("\u00e9", "\ud800"):
            payload = self._slh_payload(account=self.account[:-1] + suffix)
            with self.assertRaises(OnChainMismatchError) as ctx_acc:
                self._verify(self._craft(payload, self.slh_root))
            self.assertEqual(ctx_acc.exception.code, "ACCOUNT_MISMATCH")

        # CCIP mode must also enforce onchain.recovery_chain_id mismatch
        blob_sha = "0x" + hashlib.sha256(blob).hexdigest()
        parsed_ccip = parse_ensip5_records(
            self._slh_records(pq_recovery=f"ccip-blob:v1:sha256={blob_sha}", pq_ccip_blob="0x" + blob.hex())
        )
        with self.assertRaises(OnChainMismatchError) as ctx_rcid:
            verify_against_onchain_state(
                parsed_ccip,
                self._base_state(recovery_chain_id=10, allowed_ccip_blob_hash=blob_sha),
                ccip_envelope_key=self.key,
            )
        self.assertEqual(ctx_rcid.exception.code, "RECOVERY_CHAIN_MISMATCH")

    def test_21_gateway_url_backslash_port_zero_brackets_and_unicode_digit(self) -> None:
        rejected_urls = [
            "https://ccip.example.invalid\\guardian\\0",
            "https://h/v1\\7",
            "https://h/v1%5C7",
            "https://h/v1%5c7",
            "https://ccip.example.invalid:0/v1/blob",
            "https://ccip.example.invalid:00/v1/blob",
            "https://ccip.example.invalid/v1/../blob",
            "https://[ccip.example.invalid/v1/blob",  # urlsplit raises an untyped ValueError here
            "https://%67uardian.example.invalid/v1/blob",
        ]
        for bad_url in rejected_urls:
            with self.assertRaises(DiscoveryError, msg=bad_url) as ctx:
                validate_ccip_gateway_url(bad_url)
            self.assertEqual(ctx.exception.code, "INVALID_GATEWAY_URL", msg=bad_url)

        # A Unicode digit (Arabic-Indic three, %D9%A3) is not a numeric index segment
        unicode_digit_url = "https://ccip.example.invalid/v1/%D9%A3"
        self.assertEqual(validate_ccip_gateway_url(unicode_digit_url), unicode_digit_url)

    def test_22_strict_hex_rejects_embedded_whitespace_and_huge_chain_id(self) -> None:
        # Whitespace inside fixed hex (pq.root / address) must fail with typed DiscoveryError
        with self.assertRaises(DiscoveryError) as ctx_root:
            parse_ensip5_records({"pq.scheme": SLH, "pq.root": "0x" + "aa" * 31 + "  "})
        self.assertEqual(ctx_root.exception.code, "INVALID_PQ_ROOT")

        # Whitespace inside pq.ccip_blob must fail with INVALID_CCIP_BLOB (never struct.error / IndexError)
        for bad_blob in ("0x475051440101" + " " * 106, "0x4750" + " " * 120):
            with self.assertRaises(DiscoveryError) as ctx_blob:
                parse_ensip5_records(
                    self._slh_records(pq_recovery="ccip-blob:v1:sha256=0x" + "ab" * 32, pq_ccip_blob=bad_blob)
                )
            self.assertEqual(ctx_blob.exception.code, "INVALID_CCIP_BLOB")

        # Whitespace inside blobHex in verify_ccip_read_response must fail with MALFORMED_ENVELOPE
        blob = self._seal_quorum({"recoveryModule": self.recovery_mod})
        with self.assertRaises(EnvelopeAuthError) as ctx_resp:
            self._verify_quorum({"blobCount": 1, "blobHex": "0x" + blob.hex() + "  "})
        self.assertEqual(ctx_resp.exception.code, "MALFORMED_ENVELOPE")

        # 5000-digit chainId raises typed INVALID_CHAIN_ID (never raw ValueError int-str limit)
        with self.assertRaises(DiscoveryError) as ctx_huge:
            parse_ensip5_records(self._slh_records(pq_recovery=f"eip155:{'9' * 5000}:{self.recovery_mod}"))
        self.assertEqual(ctx_huge.exception.code, "INVALID_CHAIN_ID")

    def test_23_direct_struct_mismatched_ccip_blob_hash_fails_closed(self) -> None:
        blob_a = self._seal_quorum({"recoveryModule": self.recovery_mod, "v": 1})
        blob_b = self._seal_quorum(
            {"recoveryModule": self.recovery_mod, "v": 2},
            nonce=bytes.fromhex("b0b1b2b3b4b5b6b7a0a1a2a3a4a5a6a7"),
        )
        sha_a = "0x" + hashlib.sha256(blob_a).hexdigest()

        # Directly constructed struct pairing sha(blob_a) with blob_b bytes
        forged_struct = ParsedEnsip5Records(
            scheme=QUORUM,
            pq_root=self.erc8569_root,
            root_bytes_len=32,
            recovery_kind="ccip_blob",
            recovery_raw=f"ccip-blob:v1:sha256={sha_a}",
            recovery_chain_id=None,
            recovery_address=None,
            recovery_blob_sha256=sha_a,
            ccip_blob_hex="0x" + blob_b.hex(),
        )
        # Fail closed with and without an on-chain pin.
        for pinned in (sha_a, None):
            state = self._base_state(pq_scheme=QUORUM, pq_root=self.erc8569_root, allowed_ccip_blob_hash=pinned)
            with self.assertRaises(OnChainMismatchError) as ctx:
                verify_against_onchain_state(forged_struct, state, ccip_envelope_key=self.key)
            self.assertEqual(ctx.exception.code, "CCIP_BLOB_HASH_MISMATCH")

    def test_24_recovery_hint_dict_and_nested_list_guardian_bypass_rejected(self) -> None:
        leaky_hints: list[dict[str, object]] = [
            {"g1": self.account, "g2": self.owner},
            {"entries": [{"a": self.account}, {"b": self.owner}]},
            {self.account: "one", self.owner: "two"},
            {"recoveryModule": self.recovery_mod, "extra": self.owner},
        ]
        for bad_hint in leaky_hints:
            with self.assertRaises(GuardianTopologyLeakError, msg=str(bad_hint)):
                self._seal(bad_hint)

    def test_25_prototype_scheme_0x_upper_guardian_leak_and_canonical_json_key_order(self) -> None:
        # 1. JavaScript Object.prototype property names as pq.scheme must raise UNSUPPORTED_SCHEME
        for proto_scheme in ("toString", "constructor", "valueOf"):
            with self.assertRaises(DiscoveryError) as ctx_sch:
                parse_ensip5_records({"pq.scheme": proto_scheme, "pq.root": self.slh_root})
            self.assertEqual(ctx_sch.exception.code, "UNSUPPORTED_SCHEME")

        # 2. Uppercase 0X prefix must not bypass guardian-list or bare-address topology checks
        upper_addr_a = "0X" + self.account[2:]
        upper_addr_b = "0X" + self.owner[2:]
        with self.assertRaises(GuardianTopologyLeakError):
            parse_ensip5_records(self._slh_records(pq_recovery=upper_addr_a))
        with self.assertRaises(GuardianTopologyLeakError):
            self._seal({"g1": upper_addr_a, "g2": upper_addr_b})

        # 3. Canonical key order: integer-like keys ("10" before "2") and astral after BMP keys above U+D800
        blob = self._seal(
            {"10": "ten", "2": "two", "\uff00": 1, "\U0001f989": 2, "recoveryModule": self.recovery_mod}
        )
        hint_json = (
            f'{{"10":"ten","2":"two","recoveryModule":"{self.recovery_mod}","\\uff00":1,"\\ud83e\\udd89":2}}'
        )
        self._assert_blob_is(blob, self._slh_payload_text(hint_json))

        # 4. Uppercase 0X prefix in decrypted payload.account must fail closed with ACCOUNT_MISMATCH
        with self.assertRaises(OnChainMismatchError) as ctx_up:
            self._verify(self._craft(self._slh_payload(account=upper_addr_a), self.slh_root))
        self.assertEqual(ctx_up.exception.code, "ACCOUNT_MISMATCH")

    def test_26_case_folding_homoglyphs_do_not_hide_guardian_metadata(self) -> None:
        for name in ("guard\u0131an", "guard\u0130an", "\u017figner", "thre\u017fhold"):
            with self.assertRaises(GuardianTopologyLeakError, msg=name):
                self._seal({name: 1})
            with self.assertRaises(GuardianTopologyLeakError, msg=name):
                parse_ensip5_records({**self._slh_records(), name: "1"})
        with self.assertRaises(GuardianTopologyLeakError):
            validate_ccip_gateway_url("https://ccip.example.invalid/v1/loo%E2%84%AAup")


    def test_requires_an_explicit_blob_count_of_one(self) -> None:
        blob = self._seal({})
        with self.assertRaises(GuardianTopologyLeakError):
            self._verify({"blobHex": "0x" + blob.hex()})

    def test_rejects_fields_outside_the_single_blob_payload_schema(self) -> None:
        with self.assertRaises(GuardianTopologyLeakError):
            self._verify(self._craft(self._slh_payload(guardianCount=3), self.slh_root))
        with self.assertRaises(EnvelopeAuthError) as malformed:
            self._verify(self._craft(self._slh_payload(extra="unsupported"), self.slh_root))
        self.assertEqual(malformed.exception.code, "MALFORMED_PAYLOAD")

    def test_rejects_guardian_hostname_and_path_metadata(self) -> None:
        for url in (
            "https://guardians.example.invalid/v1/blob",
            f"https://{self.recovery_mod}.example.invalid/v1/blob",
            "https://ccip.example.invalid/v1/threshold",
            "https://ccip.example.invalid/v1/blob%3Fpart",
            "https://ccip.example.invalid/v1/blob%23meta",
        ):
            with self.subTest(url=url), self.assertRaises(GuardianTopologyLeakError):
                validate_ccip_gateway_url(url)

    def test_rejects_endpoints_rewritten_by_browsers(self) -> None:
        for url in (
            "https://127.0.0.01/v1",
            "https://1.2.3.999/v1",
            "https://example.1/v1",
            'https://ccip.example.invalid/v1/a"b',
            "https://ccip.example.invalid/v1/a^b",
        ):
            with self.subTest(url=url):
                with self.assertRaises(DiscoveryError) as malformed:
                    validate_ccip_gateway_url(url)
                self.assertEqual(malformed.exception.code, "INVALID_GATEWAY_URL")
        canonical_ip = "https://127.0.0.1/v1"
        self.assertEqual(validate_ccip_gateway_url(canonical_ip), canonical_ip)

    def test_onchain_verifier_rejects_a_direct_record_with_an_unbound_blob(self) -> None:
        parsed = parse_ensip5_records(
            self._slh_records(pq_recovery=f"eip155:{self.chain_id}:{self.recovery_mod}")
        )
        blob_hex = "0x" + self._seal({"recoveryModule": self.recovery_mod}).hex()
        with self.assertRaises(DiscoveryError) as unbound:
            verify_against_onchain_state(replace(parsed, ccip_blob_hex=blob_hex), self._base_state())
        self.assertEqual(unbound.exception.code, "UNBOUND_CCIP_BLOB")


if __name__ == "__main__":
    unittest.main()
