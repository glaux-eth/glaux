# SPDX-License-Identifier: MIT
"""ENSIP-5 post-quantum discovery and fail-closed on-chain cross-checker.

Standard-library reference implementation of the non-authoritative ENSIP-5
post-quantum key commitment records (`pq.root`, `pq.scheme`, `pq.recovery`,
optional `pq.ccip_blob`), the authenticated discovery envelope (Encrypt-then-MAC
with SHA-256 CTR and HMAC-SHA256), single-blob CCIP-Read verification (no
guardian-topology leakage), and the mandatory cross-check against authoritative
on-chain account state.

ENS name control is not post-quantum safe. Every record and gateway answer is an
untrusted hint until `verify_against_onchain_state` accepts it.

`sdk/src/ensipPqDiscovery.ts` implements the same formats and error codes. Print
the shared vectors with::

    python3 scripts/tools/ensip_pq_discovery.py --vectors
"""

from __future__ import annotations

import hashlib
import hmac
import json
import re
import secrets
import struct
import sys
from dataclasses import dataclass
from typing import Any
from urllib.parse import urlsplit

ENVELOPE_MAGIC = b"GPQD"
ENVELOPE_VERSION = 1
FLAG_GENERIC = 0x00
FLAG_CCIP_SINGLE_BLOB = 0x01
HEADER_LEN = 4 + 1 + 1 + 16 + 4  # magic(4) + ver(1) + flags(1) + nonce(16) + ct_len(4)
TAG_LEN = 32
MAX_CIPHERTEXT_LEN = 65536
MAX_AAD_LEN = 65536
MAX_SAFE_UINT = (1 << 53) - 1  # EIP-2294 / RFC 8259 I-JSON exact integer upper bound
SINGLE_BLOB_SCHEMA = "ensip5-pq-single-blob/v1"

ALLOWED_PQ_RECORD_KEYS: frozenset[str] = frozenset(
    {"pq.scheme", "pq.root", "pq.recovery", "pq.ccip_blob"}
)
ALLOWED_CCIP_RESPONSE_KEYS: frozenset[str] = frozenset(
    {"blobCount", "blobHex", "gatewayUrl"}
)
ALLOWED_CCIP_PAYLOAD_KEYS: frozenset[str] = frozenset(
    {"schema", "chainId", "account", "pqRoot", "ensNode", "scheme", "issuedAt", "expiresAt", "recoveryHint"}
)

AAD_DOMAIN = b"glaux.ensip5.pq-discovery.aad.v1"
ENC_KEY_DOMAIN = b"glaux.ensip5.enc.v1"
MAC_KEY_DOMAIN = b"glaux.ensip5.mac.v1"
TAG_DOMAIN = b"glaux.ensip5.tag.v1"

SUPPORTED_PQ_SCHEMES: dict[str, dict[str, Any]] = {
    "slh-dsa-sha2-128s:v1": {
        "root_bytes": 32,
        "security_bits": 128,
        "family": "slh-dsa",
    },
    "erc8569-quorum:0xcf61b5e4": {
        "root_bytes": 32,
        "security_bits": 128,
        "family": "erc8569-quorum",
    },
    "leansphincs-160:v1": {
        "root_bytes": 40,
        "security_bits": 160,
        "family": "leansphincs",
    },
}

CLASSICAL_DOWNGRADE_PREFIXES: tuple[str, ...] = (
    "ecdsa",
    "secp256k1",
    "p256",
    "p-256",
    "webauthn",
    "ed25519",
    "rsa",
    "dkim",
    "bls",
    "none",
    "plain",
)

_HEX_ADDR_RE = re.compile(r"^0[xX][0-9a-fA-F]{40}$")
_HEX_ANY_ADDR_RE = re.compile(r"(?<![0-9a-fA-F])0[xX][0-9a-fA-F]{40}(?=[^0-9a-fA-F]|$|0[xX])")
_HEX_40PLUS_RE = re.compile(r"[0-9a-fA-F]{40,}")
_HEX_STRICT_RE = re.compile(r"^0x[0-9a-fA-F]+$")
_DIGITS_ONLY_RE = re.compile(r"^[0-9]+$")
_BACKSLASH_ESCAPE_RE = re.compile(r"%5c", re.IGNORECASE)
_CAIP10_EIP155_RE = re.compile(r"^eip155:([1-9][0-9]*):(0x[0-9a-fA-F]{40})$")
_CCIP_BLOB_REF_RE = re.compile(r"^ccip-blob:v1:sha256=(0x[0-9a-fA-F]{64})$")
_EDGE_SPACE_RE = re.compile(r"^[\s\ufeff]|[\s\ufeff]$")
_LEADING_SPACE_RE = re.compile(r"^[\s\ufeff]+")
_FORBIDDEN_RECORD_KEY_RE = re.compile(
    r"(guardian|signer|member|quorum_list|threshold)",
    re.IGNORECASE,
)
_FORBIDDEN_TOPOLOGY_RE = re.compile(
    r"(guardian|signer|member|quorum_list|threshold|mailto:|@|\[|\]|\{|\}|,|[\s\ufeff])",
    re.IGNORECASE,
)
_FORBIDDEN_GATEWAY_PATH_RE = re.compile(
    r"(guardian|signer|member|quorum_list|threshold|lookup|address|index|\{|\}|%7b|%7d)",
    re.IGNORECASE,
)
_HOSTNAME_RE = re.compile(r"^[a-zA-Z0-9](?:[a-zA-Z0-9.-]*[a-zA-Z0-9])?$")
_IPV4_NUMBER_RE = re.compile(r"(?:[0-9]+|0x[0-9a-f]*)", re.IGNORECASE)
_IPV4_OCTET_RE = re.compile(r"(?:0|[1-9][0-9]{0,2})")
_URL_REWRITTEN_PATH_CHARS_RE = re.compile(r'["<>^`]')


class DiscoveryError(ValueError):
    """Base error carrying a machine-readable failure code."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(f"{code}: {message}")
        self.code = code
        self.message = message


class GuardianTopologyLeakError(DiscoveryError):
    """Raised when a record or URL leaks guardian addresses or topology."""

    def __init__(self, message: str) -> None:
        super().__init__("GUARDIAN_TOPOLOGY_LEAK", message)


class EnvelopeAuthError(DiscoveryError):
    """Raised when AEAD envelope parsing or MAC authentication fails."""


class OnChainMismatchError(DiscoveryError):
    """Raised when ENSIP-5 discovery diverges from authoritative on-chain state."""


@dataclass(frozen=True)
class ParsedEnsip5Records:
    """Validated, strictly normalized ENSIP-5 PQ discovery records."""

    scheme: str
    pq_root: str
    root_bytes_len: int
    recovery_kind: str  # "none" | "eip155" | "ccip_blob"
    recovery_raw: str | None
    recovery_chain_id: int | None
    recovery_address: str | None
    recovery_blob_sha256: str | None
    ccip_blob_hex: str | None


@dataclass(frozen=True)
class OnChainAccountState:
    """Authoritative on-chain state read directly from verified RPC/state proofs."""

    chain_id: int
    account_address: str
    ens_node: str
    ens_owner: str
    pq_root: str
    pq_scheme: str
    verifier_address: str
    recovery_module: str | None = None
    recovery_chain_id: int | None = None
    ens_expected_owner: str | None = None
    ens_expired: bool = False
    allowed_ccip_blob_hash: str | None = None


def _require_str(value: Any, field_name: str) -> str:
    if not isinstance(value, str):
        raise DiscoveryError("INVALID_TYPE", f"{field_name} must be a string")
    return value


def _require_uint64_positive(value: Any, field_name: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise DiscoveryError("INVALID_CHAIN_ID", f"{field_name} must be an integer")
    if value <= 0 or value > MAX_SAFE_UINT:
        raise DiscoveryError("INVALID_CHAIN_ID", f"{field_name} out of safe EIP-2294 integer range")
    return value


def _require_timestamp(
    value: Any,
    field_name: str,
    *,
    error_cls: type[DiscoveryError] = DiscoveryError,
    error_code: str = "INVALID_TIMESTAMP",
) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise error_cls(error_code, f"{field_name} must be an integer")
    if value < 0 or value > MAX_SAFE_UINT:
        raise error_cls(error_code, f"{field_name} out of valid timestamp range")
    return value


def _constant_time_lower_eq(a: Any, b: str) -> bool:
    if not isinstance(a, str):
        return False
    if b.startswith("0x") and not a.startswith("0x"):
        return False
    # JSON can carry a lone surrogate, which strict UTF-8 encoding would reject with an untyped error.
    ba = a.lower().encode("utf-8", "surrogatepass")
    bb = b.lower().encode("utf-8", "surrogatepass")
    if len(ba) != len(bb):
        return False
    return hmac.compare_digest(ba, bb)


def _parse_hex_fixed(
    value: Any,
    expected_bytes: int,
    field_name: str,
    *,
    reject_zero: bool = True,
    zero_code: str = "ZERO_VALUE",
    invalid_code: str = "INVALID_HEX",
) -> tuple[str, bytes]:
    raw = _require_str(value, field_name)
    if not raw.startswith("0x") or len(raw) != 2 + expected_bytes * 2:
        raise DiscoveryError(
            invalid_code,
            f"{field_name} must be 0x-prefixed {expected_bytes}-byte hex",
        )
    if not _HEX_STRICT_RE.fullmatch(raw):
        raise DiscoveryError(invalid_code, f"{field_name} contains non-hex characters")
    decoded = bytes.fromhex(raw[2:])
    if reject_zero and decoded == b"\x00" * expected_bytes:
        raise DiscoveryError(zero_code, f"{field_name} must not be all-zero")
    return "0x" + decoded.hex(), decoded


def _parse_address(value: Any, field_name: str) -> tuple[str, bytes]:
    return _parse_hex_fixed(
        value,
        20,
        field_name,
        reject_zero=True,
        zero_code="ZERO_ADDRESS",
        invalid_code="INVALID_ADDRESS",
    )


def _parse_bytes32(value: Any, field_name: str) -> tuple[str, bytes]:
    return _parse_hex_fixed(
        value,
        32,
        field_name,
        reject_zero=True,
        zero_code="ZERO_BYTES32",
        invalid_code="INVALID_BYTES32",
    )


def _validate_scheme(scheme: Any, *, field_name: str = "pq.scheme") -> tuple[str, dict[str, Any]]:
    raw = _require_str(scheme, field_name)
    if not raw or _EDGE_SPACE_RE.search(raw):
        raise DiscoveryError("INVALID_SCHEME", f"{field_name} must be non-empty without whitespace")
    lower = raw.lower()
    for prefix in CLASSICAL_DOWNGRADE_PREFIXES:
        if lower == prefix or lower.startswith((prefix + ":", prefix + "-")):
            raise DiscoveryError(
                "SCHEME_DOWNGRADE",
                f"{field_name} specifies classical or downgraded scheme '{raw}'",
            )
    meta = SUPPORTED_PQ_SCHEMES.get(raw)
    if meta is None:
        raise DiscoveryError("UNSUPPORTED_SCHEME", f"Unsupported PQ scheme '{raw}'")
    return raw, meta


def _parse_pq_root_for_scheme(pq_root: Any, scheme: str, *, field_name: str = "pq.root") -> tuple[str, bytes]:
    _, meta = _validate_scheme(scheme)
    expected_bytes = int(meta["root_bytes"])
    return _parse_hex_fixed(
        pq_root,
        expected_bytes,
        field_name,
        reject_zero=True,
        zero_code="ZERO_PQ_ROOT",
        invalid_code="INVALID_PQ_ROOT",
    )


def _check_no_guardian_topology_leak(recovery_raw: str) -> None:
    if len(_HEX_ANY_ADDR_RE.findall(recovery_raw)) >= 2:
        raise GuardianTopologyLeakError(
            "pq.recovery contains multiple addresses (plaintext guardian list forbidden)"
        )
    if _HEX_ADDR_RE.match(recovery_raw):
        raise GuardianTopologyLeakError(
            "pq.recovery must not be a bare address; use eip155:<chainId>:<module> or ccip-blob:v1"
        )
    if "://" in recovery_raw or "http:" in recovery_raw.lower() or "https:" in recovery_raw.lower():
        raise GuardianTopologyLeakError(
            "pq.recovery must not embed direct lookup URLs; use ccip-blob:v1:sha256=<digest>"
        )
    if _FORBIDDEN_TOPOLOGY_RE.search(recovery_raw):
        raise GuardianTopologyLeakError(
            "pq.recovery contains forbidden guardian-topology metadata or list syntax"
        )


def _canonical_json_bytes(obj: dict[str, Any]) -> bytes:
    def _validate_json_val(val: Any) -> None:
        if val is None or isinstance(val, (str, bool)):
            return
        if isinstance(val, int):
            if val < -MAX_SAFE_UINT or val > MAX_SAFE_UINT:
                raise DiscoveryError("INVALID_JSON_VALUE", "integer out of safe I-JSON range")
            return
        if isinstance(val, float):
            raise DiscoveryError("INVALID_JSON_VALUE", "floating-point values forbidden in canonical JSON")
        if isinstance(val, list):
            for item in val:
                _validate_json_val(item)
            return
        if isinstance(val, dict):
            for k, v in val.items():
                if not isinstance(k, str):
                    raise DiscoveryError("INVALID_JSON_VALUE", "JSON object keys must be strings")
                _validate_json_val(v)
            return
        raise DiscoveryError("INVALID_JSON_VALUE", f"unsupported canonical JSON value type: {type(val).__name__}")

    _validate_json_val(obj)
    return json.dumps(
        obj,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
        allow_nan=False,
    ).encode("ascii")


def _validate_recovery_hint(
    recovery_hint: Any,
    *,
    error_cls: type[DiscoveryError] = DiscoveryError,
    error_code: str = "INVALID_RECOVERY_HINT",
) -> dict[str, Any]:
    if not isinstance(recovery_hint, dict):
        raise error_cls(error_code, "recoveryHint must be a JSON object")

    def _scan_no_leak(node: Any) -> int:
        if isinstance(node, str):
            found = len(_HEX_ANY_ADDR_RE.findall(node))
            if found >= 2:
                raise GuardianTopologyLeakError(
                    "recoveryHint string embeds multiple addresses (guardian list forbidden)"
                )
            return found
        if isinstance(node, list):
            total = sum(_scan_no_leak(item) for item in node)
            if total >= 2:
                raise GuardianTopologyLeakError(
                    "recoveryHint array embeds multiple addresses (guardian list forbidden)"
                )
            return total
        if isinstance(node, dict):
            total = 0
            for k, v in node.items():
                if not isinstance(k, str):
                    raise error_cls(error_code, "recoveryHint keys must be strings")
                if _FORBIDDEN_RECORD_KEY_RE.search(k):
                    raise GuardianTopologyLeakError(
                        f"recoveryHint field '{k}' leaks guardian-topology metadata"
                    )
                total += len(_HEX_ANY_ADDR_RE.findall(k))
                total += _scan_no_leak(v)
                if total >= 2:
                    raise GuardianTopologyLeakError(
                        "recoveryHint object embeds multiple addresses (guardian list forbidden)"
                    )
            return total
        return 0

    _scan_no_leak(recovery_hint)
    normalized = dict(recovery_hint)
    if "recoveryModule" in normalized and normalized["recoveryModule"] is not None:
        norm_mod, _ = _parse_address(normalized["recoveryModule"], "recoveryHint.recoveryModule")
        normalized["recoveryModule"] = norm_mod
    if "recoveryChainId" in normalized and normalized["recoveryChainId"] is not None:
        normalized["recoveryChainId"] = _require_uint64_positive(
            normalized["recoveryChainId"],
            "recoveryHint.recoveryChainId",
        )
    return normalized


def parse_ensip5_records(records: dict[str, str]) -> ParsedEnsip5Records:
    """Parse and strictly validate ENSIP-5 `pq.*` text records.

    All parsed records remain untrusted discovery hints until verified by
    `verify_against_onchain_state`.
    """
    if not isinstance(records, dict):
        raise DiscoveryError("INVALID_RECORDS", "records must be a dict")

    for rec_key in records:
        key_str = _require_str(rec_key, "record_key")
        if _FORBIDDEN_RECORD_KEY_RE.search(key_str):
            raise GuardianTopologyLeakError(
                f"ENSIP-5 record key '{key_str}' leaks guardian-topology metadata"
            )
        if _LEADING_SPACE_RE.sub("", key_str).lower().startswith("pq.") and key_str not in ALLOWED_PQ_RECORD_KEYS:
            raise DiscoveryError(
                "UNSUPPORTED_PQ_RECORD",
                f"Unsupported or non-canonical ENSIP-5 PQ record '{key_str}'",
            )

    if "pq.scheme" not in records:
        raise DiscoveryError("MISSING_SCHEME", "Missing required ENSIP-5 record 'pq.scheme'")
    if "pq.root" not in records:
        raise DiscoveryError("MISSING_PQ_ROOT", "Missing required ENSIP-5 record 'pq.root'")

    scheme, meta = _validate_scheme(records["pq.scheme"])
    root_bytes_len = int(meta["root_bytes"])
    pq_root, _ = _parse_pq_root_for_scheme(records["pq.root"], scheme)

    recovery_val = records.get("pq.recovery")
    ccip_blob_val = records.get("pq.ccip_blob")

    recovery_kind = "none"
    recovery_raw: str | None = None
    recovery_chain_id: int | None = None
    recovery_address: str | None = None
    recovery_blob_sha256: str | None = None

    if recovery_val is not None and recovery_val != "":
        recovery_raw = _require_str(recovery_val, "pq.recovery")
        _check_no_guardian_topology_leak(recovery_raw)

        caip_match = _CAIP10_EIP155_RE.match(recovery_raw)
        ccip_match = _CCIP_BLOB_REF_RE.match(recovery_raw)
        if caip_match:
            recovery_kind = "eip155"
            cid_digits = caip_match.group(1)
            if len(cid_digits) > 16:
                raise DiscoveryError(
                    "INVALID_CHAIN_ID",
                    "pq.recovery.chainId out of safe EIP-2294 integer range",
                )
            recovery_chain_id = _require_uint64_positive(int(cid_digits), "pq.recovery.chainId")
            recovery_address, _ = _parse_address(caip_match.group(2), "pq.recovery.address")
            recovery_raw = f"eip155:{recovery_chain_id}:{recovery_address}"
        elif ccip_match:
            recovery_kind = "ccip_blob"
            recovery_blob_sha256, _ = _parse_bytes32(ccip_match.group(1), "pq.recovery.sha256")
            recovery_raw = f"ccip-blob:v1:sha256={recovery_blob_sha256}"
        else:
            raise DiscoveryError(
                "INVALID_RECOVERY_RECORD",
                "pq.recovery must be eip155:<chainId>:<addr> or ccip-blob:v1:sha256=<bytes32>",
            )

    ccip_blob_hex: str | None = None
    if ccip_blob_val is not None and ccip_blob_val != "":
        blob_str = _require_str(ccip_blob_val, "pq.ccip_blob")
        min_hex_len = 2 + (HEADER_LEN + 1 + TAG_LEN) * 2
        if (
            not blob_str.startswith("0x")
            or len(blob_str) < min_hex_len
            or len(blob_str) % 2 != 0
            or not _HEX_STRICT_RE.fullmatch(blob_str)
        ):
            raise DiscoveryError("INVALID_CCIP_BLOB", "pq.ccip_blob must be a valid 0x-prefixed envelope")
        blob_bytes = bytes.fromhex(blob_str[2:])
        if (
            blob_bytes[:4] != ENVELOPE_MAGIC
            or blob_bytes[4] != ENVELOPE_VERSION
            or blob_bytes[5] != FLAG_CCIP_SINGLE_BLOB
        ):
            raise DiscoveryError("INVALID_CCIP_BLOB", "pq.ccip_blob has invalid CCIP single-blob header")
        blob_ct_len = struct.unpack(">I", blob_bytes[22:26])[0]
        if not (1 <= blob_ct_len <= MAX_CIPHERTEXT_LEN) or len(blob_bytes) != HEADER_LEN + blob_ct_len + TAG_LEN:
            raise DiscoveryError("INVALID_CCIP_BLOB", "pq.ccip_blob envelope length mismatch")
        if recovery_kind != "ccip_blob" or recovery_blob_sha256 is None:
            raise DiscoveryError(
                "UNBOUND_CCIP_BLOB",
                "pq.ccip_blob requires pq.recovery=ccip-blob:v1:sha256=<digest>",
            )
        actual_sha256 = "0x" + hashlib.sha256(blob_bytes).hexdigest()
        if not hmac.compare_digest(actual_sha256, recovery_blob_sha256):
            raise DiscoveryError(
                "CCIP_BLOB_HASH_MISMATCH",
                "pq.ccip_blob digest does not match pq.recovery commitment",
            )
        ccip_blob_hex = "0x" + blob_bytes.hex()

    return ParsedEnsip5Records(
        scheme=scheme,
        pq_root=pq_root,
        root_bytes_len=root_bytes_len,
        recovery_kind=recovery_kind,
        recovery_raw=recovery_raw,
        recovery_chain_id=recovery_chain_id,
        recovery_address=recovery_address,
        recovery_blob_sha256=recovery_blob_sha256,
        ccip_blob_hex=ccip_blob_hex,
    )


def build_aad(
    chain_id: int,
    account_address: str,
    pq_root: str,
    ens_node: str,
) -> bytes:
    """Build canonical AEAD AAD = domain || chainId || accountAddress || len(pqRoot) || pqRoot || ensNode."""
    cid = _require_uint64_positive(chain_id, "chain_id")
    _, acct_bytes = _parse_address(account_address, "account_address")
    root_str = _require_str(pq_root, "pq_root")
    if not root_str.startswith("0x") or len(root_str) not in (66, 82):
        raise DiscoveryError("INVALID_PQ_ROOT", "pq_root must be 32-byte or 40-byte 0x hex")
    root_len = (len(root_str) - 2) // 2
    _, root_bytes = _parse_hex_fixed(
        root_str,
        root_len,
        "pq_root",
        reject_zero=True,
        zero_code="ZERO_PQ_ROOT",
        invalid_code="INVALID_PQ_ROOT",
    )
    _, node_bytes = _parse_bytes32(ens_node, "ens_node")
    return (
        AAD_DOMAIN
        + struct.pack(">Q", cid)
        + acct_bytes
        + struct.pack(">H", len(root_bytes))
        + root_bytes
        + node_bytes
    )


def _derive_subkeys(shared_key: bytes, nonce: bytes) -> tuple[bytes, bytes]:
    enc_key = hmac.new(shared_key, ENC_KEY_DOMAIN + nonce, hashlib.sha256).digest()
    mac_key = hmac.new(shared_key, MAC_KEY_DOMAIN + nonce, hashlib.sha256).digest()
    return enc_key, mac_key


def _sha256_ctr_xor(enc_key: bytes, nonce: bytes, data: bytes) -> bytes:
    out = bytearray(len(data))
    offset = 0
    counter = 0
    total = len(data)
    while offset < total:
        block = hashlib.sha256(enc_key + nonce + struct.pack(">I", counter)).digest()
        chunk_len = min(32, total - offset)
        for i in range(chunk_len):
            out[offset + i] = data[offset + i] ^ block[i]
        offset += chunk_len
        counter += 1
    return bytes(out)


def _compute_tag(mac_key: bytes, aad: bytes, header: bytes, ciphertext: bytes) -> bytes:
    mac_input = TAG_DOMAIN + struct.pack(">I", len(aad)) + aad + header + ciphertext
    return hmac.new(mac_key, mac_input, hashlib.sha256).digest()


def seal_envelope(
    shared_key: bytes,
    plaintext: bytes,
    aad: bytes,
    *,
    nonce: bytes | None = None,
    flags: int = FLAG_GENERIC,
) -> bytes:
    """Encrypt-then-MAC AEAD envelope (SHA-256 CTR + HMAC-SHA256)."""
    if not isinstance(shared_key, (bytes, bytearray)) or len(shared_key) != 32:
        raise EnvelopeAuthError("INVALID_KEY", "shared_key must be exactly 32 bytes")
    if not isinstance(plaintext, (bytes, bytearray)) or not (1 <= len(plaintext) <= MAX_CIPHERTEXT_LEN):
        raise EnvelopeAuthError("INVALID_PLAINTEXT", "plaintext length must be in 1..65536 bytes")
    if not isinstance(aad, (bytes, bytearray)) or not (1 <= len(aad) <= MAX_AAD_LEN):
        raise EnvelopeAuthError("INVALID_AAD", "aad length must be in 1..65536 bytes")
    if flags not in (FLAG_GENERIC, FLAG_CCIP_SINGLE_BLOB):
        raise EnvelopeAuthError("INVALID_FLAGS", f"unsupported envelope flags: {flags}")

    if nonce is None:
        nonce_bytes = secrets.token_bytes(16)
    else:
        if not isinstance(nonce, (bytes, bytearray)) or len(nonce) != 16:
            raise EnvelopeAuthError("INVALID_NONCE", "nonce must be exactly 16 bytes")
        nonce_bytes = bytes(nonce)

    key_bytes = bytes(shared_key)
    pt_bytes = bytes(plaintext)
    aad_bytes = bytes(aad)

    enc_key, mac_key = _derive_subkeys(key_bytes, nonce_bytes)
    header = (
        ENVELOPE_MAGIC
        + bytes([ENVELOPE_VERSION, flags])
        + nonce_bytes
        + struct.pack(">I", len(pt_bytes))
    )
    ciphertext = _sha256_ctr_xor(enc_key, nonce_bytes, pt_bytes)
    tag = _compute_tag(mac_key, aad_bytes, header, ciphertext)
    return header + ciphertext + tag


def open_envelope(
    shared_key: bytes,
    envelope: bytes,
    aad: bytes,
    *,
    expected_flags: int | None = None,
) -> tuple[bytes, int]:
    """Authenticate and decrypt an AEAD envelope (constant-time MAC before decrypt)."""
    if not isinstance(shared_key, (bytes, bytearray)) or len(shared_key) != 32:
        raise EnvelopeAuthError("INVALID_KEY", "shared_key must be exactly 32 bytes")
    if not isinstance(envelope, (bytes, bytearray)) or len(envelope) < HEADER_LEN + 1 + TAG_LEN:
        raise EnvelopeAuthError("MALFORMED_ENVELOPE", "envelope is too short")
    if not isinstance(aad, (bytes, bytearray)) or not (1 <= len(aad) <= MAX_AAD_LEN):
        raise EnvelopeAuthError("INVALID_AAD", "aad length must be in 1..65536 bytes")

    env = bytes(envelope)
    if env[:4] != ENVELOPE_MAGIC:
        raise EnvelopeAuthError("MALFORMED_ENVELOPE", "invalid envelope magic")
    version = env[4]
    if version != ENVELOPE_VERSION:
        raise EnvelopeAuthError("UNSUPPORTED_VERSION", f"unsupported envelope version {version}")
    flags = env[5]
    if flags not in (FLAG_GENERIC, FLAG_CCIP_SINGLE_BLOB):
        raise EnvelopeAuthError("INVALID_FLAGS", f"unsupported envelope flags {flags}")
    if expected_flags is not None and flags != expected_flags:
        raise EnvelopeAuthError("FLAGS_MISMATCH", f"expected flags {expected_flags}, got {flags}")

    nonce = env[6:22]
    ct_len = struct.unpack(">I", env[22:26])[0]
    if not (1 <= ct_len <= MAX_CIPHERTEXT_LEN):
        raise EnvelopeAuthError("MALFORMED_ENVELOPE", "ciphertext length out of bounds")
    if len(env) != HEADER_LEN + ct_len + TAG_LEN:
        raise EnvelopeAuthError("MALFORMED_ENVELOPE", "envelope length does not match header")

    header = env[:HEADER_LEN]
    ciphertext = env[HEADER_LEN : HEADER_LEN + ct_len]
    received_tag = env[HEADER_LEN + ct_len :]

    enc_key, mac_key = _derive_subkeys(bytes(shared_key), nonce)
    expected_tag = _compute_tag(mac_key, bytes(aad), header, ciphertext)
    if not hmac.compare_digest(expected_tag, received_tag):
        raise EnvelopeAuthError("TAG_VERIFICATION_FAILED", "AEAD tag or AAD mismatch")

    plaintext = _sha256_ctr_xor(enc_key, nonce, ciphertext)
    return plaintext, flags


def _percent_decode_strict(path: str) -> str:
    idx = 0
    out = bytearray()
    n = len(path)
    while idx < n:
        ch = path[idx]
        if ch == "%":
            if idx + 2 >= n:
                raise DiscoveryError("INVALID_GATEWAY_URL", "Malformed percent-encoding in gateway path")
            hex_pair = path[idx + 1 : idx + 3]
            if not all(c in "0123456789abcdefABCDEF" for c in hex_pair):
                raise DiscoveryError("INVALID_GATEWAY_URL", "Malformed percent-encoding in gateway path")
            out.append(int(hex_pair, 16))
            idx += 3
        else:
            out.extend(ch.encode("utf-8"))
            idx += 1
    try:
        decoded = out.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise DiscoveryError("INVALID_GATEWAY_URL", "Invalid UTF-8 percent-encoding in gateway path") from exc
    if any(ord(c) <= 0x1F or ord(c) == 0x7F for c in decoded):
        raise DiscoveryError("INVALID_GATEWAY_URL", "Control character in decoded gateway path")
    if "%" in decoded:
        raise GuardianTopologyLeakError("Double-encoded CCIP-Read gateway path is forbidden")
    return decoded


def validate_ccip_gateway_url(url: str) -> str:
    """Validate that a CCIP-Read gateway URL is a single-blob opaque endpoint.

    Rejects query parameters, fragments, credentials, non-HTTPS schemes, and
    per-guardian path segments that would leak social-recovery topology.
    """
    raw = _require_str(url, "gatewayUrl")
    if not raw or raw != raw.strip() or any(ord(c) <= 0x20 or ord(c) >= 0x7F for c in raw):
        raise DiscoveryError("INVALID_GATEWAY_URL", "CCIP-Read gateway URL contains invalid characters")
    if "\\" in raw or _BACKSLASH_ESCAPE_RE.search(raw):
        raise DiscoveryError("INVALID_GATEWAY_URL", "CCIP-Read gateway URL must not contain backslashes")
    try:
        parts = urlsplit(raw)
    except ValueError as exc:  # unbalanced or invalid IPv6 brackets
        raise DiscoveryError("INVALID_GATEWAY_URL", "CCIP-Read gateway URL is malformed") from exc
    if parts.scheme != "https" or not raw.lower().startswith("https://"):
        raise DiscoveryError("INVALID_GATEWAY_URL", "CCIP-Read gateway must use https://")
    if "@" in parts.netloc or parts.username is not None or parts.password is not None:
        raise DiscoveryError("INVALID_GATEWAY_URL", "CCIP-Read gateway must not include credentials")
    host = parts.hostname
    if not host or ".." in host or not _HOSTNAME_RE.fullmatch(host):
        raise DiscoveryError("INVALID_GATEWAY_URL", "CCIP-Read gateway has invalid hostname")
    labels = host.split(".")
    # Browsers interpret numeric final labels as IPv4. Accept only canonical dotted decimal in that case.
    if _IPV4_NUMBER_RE.fullmatch(labels[-1]) and (
        len(labels) != 4 or any(not _IPV4_OCTET_RE.fullmatch(label) or int(label) > 255 for label in labels)
    ):
        raise DiscoveryError("INVALID_GATEWAY_URL", "CCIP-Read gateway has invalid or non-canonical IPv4 hostname")
    try:
        port = parts.port
    except ValueError as exc:
        raise DiscoveryError("INVALID_GATEWAY_URL", "CCIP-Read gateway has invalid port") from exc
    if port is not None and not (1 <= port <= 65535):
        raise DiscoveryError("INVALID_GATEWAY_URL", "CCIP-Read gateway has invalid port")
    if "?" in raw or "#" in raw or parts.query or parts.fragment:
        raise GuardianTopologyLeakError(
            "CCIP-Read gateway URL must not contain query parameters or fragments"
        )
    if _FORBIDDEN_RECORD_KEY_RE.search(host) or _HEX_40PLUS_RE.search(host):
        raise GuardianTopologyLeakError("CCIP-Read gateway hostname leaks per-guardian lookup structure")
    rest = raw[8:]
    slash_idx = rest.find("/")
    raw_path = "" if slash_idx == -1 else rest[slash_idx:]
    if parts.path != raw_path:
        raise DiscoveryError("INVALID_GATEWAY_URL", "CCIP-Read gateway path normalization mismatch")
    decoded_path = _percent_decode_strict(parts.path)
    if "\\" in decoded_path:
        raise DiscoveryError("INVALID_GATEWAY_URL", "CCIP-Read gateway path must not contain backslashes")
    if "?" in decoded_path or "#" in decoded_path:
        raise GuardianTopologyLeakError("CCIP-Read gateway path must not encode query or fragment delimiters")
    for seg in raw_path.split("/") + decoded_path.split("/"):
        if seg in (".", ".."):
            raise DiscoveryError("INVALID_GATEWAY_URL", "CCIP-Read gateway path must not contain dot segments")
    if _FORBIDDEN_GATEWAY_PATH_RE.search(parts.path) or _FORBIDDEN_GATEWAY_PATH_RE.search(decoded_path):
        raise GuardianTopologyLeakError(
            "CCIP-Read gateway path leaks per-guardian lookup structure"
        )
    if _HEX_40PLUS_RE.search(parts.path) or _HEX_40PLUS_RE.search(decoded_path):
        raise GuardianTopologyLeakError(
            "CCIP-Read gateway path must not embed raw guardian/account addresses or digests"
        )
    for segment in decoded_path.split("/"):
        if segment and _DIGITS_ONLY_RE.match(segment):
            raise GuardianTopologyLeakError(
                "CCIP-Read gateway path must not include numeric per-guardian index segments"
            )
    if _URL_REWRITTEN_PATH_CHARS_RE.search(raw_path):
        raise DiscoveryError("INVALID_GATEWAY_URL", "CCIP-Read gateway path normalization mismatch")
    return raw


def seal_ccip_single_blob(
    shared_key: bytes,
    *,
    chain_id: int,
    account_address: str,
    pq_root: str,
    ens_node: str,
    scheme: str,
    recovery_hint: dict[str, Any],
    nonce: bytes | None = None,
    issued_at: int = 0,
    expires_at: int = 0,
) -> bytes:
    """Create a single-blob CCIP-Read AEAD envelope bound to (chainId, account, pqRoot, ensNode)."""
    validated_scheme, _ = _validate_scheme(scheme)
    norm_account, _ = _parse_address(account_address, "account_address")
    norm_root, _ = _parse_pq_root_for_scheme(pq_root, validated_scheme)
    norm_node, _ = _parse_bytes32(ens_node, "ens_node")
    cid = _require_uint64_positive(chain_id, "chain_id")
    iat = _require_timestamp(issued_at, "issued_at")
    exp = _require_timestamp(expires_at, "expires_at")
    if exp > 0 and exp <= iat:
        raise DiscoveryError("INVALID_TIMESTAMP", "expires_at must be greater than issued_at")
    normalized_hint = _validate_recovery_hint(recovery_hint)

    payload = {
        "schema": SINGLE_BLOB_SCHEMA,
        "chainId": cid,
        "account": norm_account,
        "pqRoot": norm_root,
        "ensNode": norm_node,
        "scheme": validated_scheme,
        "issuedAt": iat,
        "expiresAt": exp,
        "recoveryHint": normalized_hint,
    }
    aad = build_aad(cid, norm_account, norm_root, norm_node)
    return seal_envelope(
        shared_key,
        _canonical_json_bytes(payload),
        aad,
        nonce=nonce,
        flags=FLAG_CCIP_SINGLE_BLOB,
    )


def verify_ccip_read_response(
    response: dict[str, Any],
    shared_key: bytes,
    *,
    expected_chain_id: int,
    expected_account: str,
    expected_pq_root: str,
    expected_ens_node: str,
    expected_scheme: str,
    now: int | None = None,
) -> dict[str, Any]:
    """Verify a single-blob CCIP-Read response envelope against bound AAD & fields."""
    if not isinstance(response, dict):
        raise DiscoveryError("INVALID_CCIP_RESPONSE", "CCIP-Read response must be an object")
    if "blobs" in response or "guardians" in response:
        raise GuardianTopologyLeakError(
            "CCIP-Read response must be a single opaque blob (no guardian arrays or multi-blobs)"
        )
    for resp_key in response:
        if not isinstance(resp_key, str) or resp_key not in ALLOWED_CCIP_RESPONSE_KEYS:
            raise GuardianTopologyLeakError(
                f"CCIP-Read response contains forbidden unencrypted field '{resp_key}'"
            )
    blob_count = response.get("blobCount")
    if isinstance(blob_count, bool) or not isinstance(blob_count, int) or blob_count != 1:
        raise GuardianTopologyLeakError("CCIP-Read response blobCount must be integer 1")

    validated_now: int | None = None
    if now is not None:
        validated_now = _require_timestamp(now, "now")

    gateway_url = response.get("gatewayUrl")
    if gateway_url is not None:
        validate_ccip_gateway_url(gateway_url)

    blob_hex = _require_str(response.get("blobHex"), "blobHex")
    if (
        not blob_hex.startswith("0x")
        or len(blob_hex) < 4
        or len(blob_hex) % 2 != 0
        or not _HEX_STRICT_RE.fullmatch(blob_hex)
    ):
        raise EnvelopeAuthError("MALFORMED_ENVELOPE", "blobHex must be 0x-prefixed even-length hex")
    blob_bytes = bytes.fromhex(blob_hex[2:])

    norm_scheme, _ = _validate_scheme(expected_scheme)
    norm_account, _ = _parse_address(expected_account, "expected_account")
    norm_root, _ = _parse_pq_root_for_scheme(expected_pq_root, norm_scheme)
    norm_node, _ = _parse_bytes32(expected_ens_node, "expected_ens_node")
    cid = _require_uint64_positive(expected_chain_id, "expected_chain_id")

    aad = build_aad(cid, norm_account, norm_root, norm_node)
    plaintext, _ = open_envelope(
        shared_key,
        blob_bytes,
        aad,
        expected_flags=FLAG_CCIP_SINGLE_BLOB,
    )
    try:
        payload = json.loads(plaintext.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise EnvelopeAuthError("MALFORMED_PAYLOAD", "decrypted CCIP blob is not valid UTF-8 JSON") from exc

    if not isinstance(payload, dict) or payload.get("schema") != SINGLE_BLOB_SCHEMA:
        raise EnvelopeAuthError("INVALID_SCHEMA", "unexpected CCIP single-blob schema")
    for field in payload:
        if _FORBIDDEN_RECORD_KEY_RE.search(field):
            raise GuardianTopologyLeakError(f"CCIP payload field '{field}' leaks guardian-topology metadata")
        if field not in ALLOWED_CCIP_PAYLOAD_KEYS:
            raise EnvelopeAuthError("MALFORMED_PAYLOAD", f"CCIP payload contains unexpected field '{field}'")

    payload_cid = payload.get("chainId")
    if isinstance(payload_cid, bool) or not isinstance(payload_cid, int):
        raise EnvelopeAuthError("MALFORMED_PAYLOAD", "CCIP payload chainId must be an integer")
    if payload_cid != cid:
        raise OnChainMismatchError("CHAIN_ID_MISMATCH", "CCIP payload chainId mismatch")
    if not _constant_time_lower_eq(payload.get("account"), norm_account):
        raise OnChainMismatchError("ACCOUNT_MISMATCH", "CCIP payload account mismatch")
    if not _constant_time_lower_eq(payload.get("pqRoot"), norm_root):
        raise OnChainMismatchError("PQ_ROOT_MISMATCH", "CCIP payload pqRoot mismatch")
    if not _constant_time_lower_eq(payload.get("ensNode"), norm_node):
        raise OnChainMismatchError("ENS_NODE_MISMATCH", "CCIP payload ensNode mismatch")
    if payload.get("scheme") != norm_scheme:
        raise OnChainMismatchError("SCHEME_MISMATCH", "CCIP payload scheme mismatch")

    issued_at = _require_timestamp(
        payload.get("issuedAt", 0),
        "issuedAt",
        error_cls=EnvelopeAuthError,
        error_code="MALFORMED_PAYLOAD",
    )
    expires_at = _require_timestamp(
        payload.get("expiresAt", 0),
        "expiresAt",
        error_cls=EnvelopeAuthError,
        error_code="MALFORMED_PAYLOAD",
    )
    if expires_at > 0 and expires_at <= issued_at:
        raise EnvelopeAuthError("MALFORMED_PAYLOAD", "expiresAt must be greater than issuedAt")
    if expires_at > 0:
        if validated_now is None:
            raise OnChainMismatchError(
                "MISSING_TIMESTAMP",
                "now timestamp is required to verify expiring CCIP single-blob",
            )
        if validated_now >= expires_at:
            raise OnChainMismatchError("CCIP_BLOB_EXPIRED", "CCIP single-blob discovery hint expired")

    payload["recoveryHint"] = _validate_recovery_hint(
        payload.get("recoveryHint"),
        error_cls=EnvelopeAuthError,
        error_code="MALFORMED_PAYLOAD",
    )
    return payload


def verify_against_onchain_state(
    parsed_ens: ParsedEnsip5Records,
    onchain_account_state: OnChainAccountState,
    *,
    ccip_envelope_key: bytes | None = None,
    ccip_gateway_url: str | None = None,
    now: int | None = None,
) -> dict[str, Any]:
    """Fail-closed cross-check of untrusted ENSIP-5 discovery against on-chain state.

    Even if the ENS resolver and CCIP-Read gateway are 100% attacker-controlled,
    any spoofed, stale, downgraded, expired, transferred, wrong-chain, or
    mismatched `pq.root` / `pq.scheme` / `pq.recovery` / `pq.ccip_blob` causes
    immediate rejection.
    """
    if not isinstance(parsed_ens, ParsedEnsip5Records):
        raise DiscoveryError("INVALID_TYPE", "parsed_ens must be ParsedEnsip5Records")
    if not isinstance(onchain_account_state, OnChainAccountState):
        raise DiscoveryError("INVALID_TYPE", "onchain_account_state must be OnChainAccountState")

    # 1. Validate authoritative on-chain state inputs fail-closed.
    chain_id = _require_uint64_positive(onchain_account_state.chain_id, "onchain.chain_id")
    account_addr, _ = _parse_address(onchain_account_state.account_address, "onchain.account_address")
    ens_node, _ = _parse_bytes32(onchain_account_state.ens_node, "onchain.ens_node")
    ens_owner, _ = _parse_address(onchain_account_state.ens_owner, "onchain.ens_owner")
    verifier_addr, _ = _parse_address(onchain_account_state.verifier_address, "onchain.verifier_address")
    onchain_scheme, _ = _validate_scheme(onchain_account_state.pq_scheme, field_name="onchain.pq_scheme")
    onchain_root, _ = _parse_pq_root_for_scheme(
        onchain_account_state.pq_root,
        onchain_scheme,
        field_name="onchain.pq_root",
    )
    if not isinstance(onchain_account_state.ens_expired, bool):
        raise DiscoveryError("INVALID_TYPE", "onchain.ens_expired must be a boolean")

    if onchain_account_state.ens_expired:
        raise OnChainMismatchError("ENS_NAME_EXPIRED", "ENS name is expired; discovery rejected")

    if onchain_account_state.ens_expected_owner is not None:
        expected_owner, _ = _parse_address(
            onchain_account_state.ens_expected_owner,
            "onchain.ens_expected_owner",
        )
        if not _constant_time_lower_eq(ens_owner, expected_owner):
            raise OnChainMismatchError(
                "ENS_NAME_TRANSFERRED",
                "ENS name owner changed; refusing stale or hijacked discovery records",
            )

    onchain_recovery_module: str | None = None
    if onchain_account_state.recovery_module is not None:
        onchain_recovery_module, _ = _parse_address(
            onchain_account_state.recovery_module,
            "onchain.recovery_module",
        )
    expected_recovery_chain_id = (
        _require_uint64_positive(onchain_account_state.recovery_chain_id, "onchain.recovery_chain_id")
        if onchain_account_state.recovery_chain_id is not None
        else chain_id
    )
    expected_blob_hash: str | None = None
    if onchain_account_state.allowed_ccip_blob_hash is not None:
        expected_blob_hash, _ = _parse_bytes32(
            onchain_account_state.allowed_ccip_blob_hash,
            "onchain.allowed_ccip_blob_hash",
        )
    if now is not None:
        _require_timestamp(now, "now")

    # Validate parsed_ens structural invariants (defends against direct struct construction).
    if parsed_ens.recovery_kind not in ("none", "eip155", "ccip_blob"):
        raise DiscoveryError("INVALID_RECOVERY_RECORD", f"Invalid recovery_kind '{parsed_ens.recovery_kind}'")
    parsed_scheme, _ = _validate_scheme(parsed_ens.scheme)
    parsed_root, _ = _parse_pq_root_for_scheme(parsed_ens.pq_root, parsed_scheme)

    # 2. Cross-check PQ scheme (rejects downgrade or verifier mismatch).
    if parsed_scheme != onchain_scheme:
        raise OnChainMismatchError(
            "SCHEME_MISMATCH",
            f"ENS pq.scheme '{parsed_scheme}' != on-chain '{onchain_scheme}'",
        )

    # 3. Cross-check PQ root (constant-time).
    if not _constant_time_lower_eq(parsed_root, onchain_root):
        raise OnChainMismatchError(
            "PQ_ROOT_MISMATCH",
            "ENS pq.root does not match authoritative on-chain pqRoot commitment",
        )

    # 4. Cross-check on-chain CCIP blob pinning (cannot be bypassed by downgrading/stripping pq.recovery).
    if expected_blob_hash is not None and parsed_ens.recovery_kind != "ccip_blob":
        raise OnChainMismatchError(
            "CCIP_BLOB_REQUIRED",
            "On-chain state pins allowed_ccip_blob_hash; ENS must supply matching ccip-blob",
        )
    if parsed_ens.recovery_kind != "ccip_blob" and parsed_ens.ccip_blob_hex not in (None, ""):
        raise DiscoveryError(
            "UNBOUND_CCIP_BLOB",
            "pq.ccip_blob requires pq.recovery=ccip-blob:v1:sha256=<digest>",
        )

    # 5. Cross-check recovery binding.
    verified_ccip_payload: dict[str, Any] | None = None
    if parsed_ens.recovery_kind == "eip155":
        if onchain_recovery_module is None:
            raise OnChainMismatchError(
                "RECOVERY_UNEXPECTED",
                "ENS specifies pq.recovery module but on-chain account has no recovery module",
            )
        parsed_recovery_cid = _require_uint64_positive(
            parsed_ens.recovery_chain_id,
            "parsed_ens.recovery_chain_id",
        )
        if parsed_recovery_cid != expected_recovery_chain_id:
            raise OnChainMismatchError(
                "RECOVERY_CHAIN_MISMATCH",
                f"ENS recovery chainId {parsed_recovery_cid} != on-chain {expected_recovery_chain_id}",
            )
        if parsed_ens.recovery_address is None or not _constant_time_lower_eq(
            parsed_ens.recovery_address,
            onchain_recovery_module,
        ):
            raise OnChainMismatchError(
                "RECOVERY_MODULE_MISMATCH",
                "ENS pq.recovery module address does not match on-chain recovery module",
            )
    elif parsed_ens.recovery_kind == "ccip_blob":
        if expected_blob_hash is not None and (
            parsed_ens.recovery_blob_sha256 is None
            or not _constant_time_lower_eq(parsed_ens.recovery_blob_sha256, expected_blob_hash)
        ):
            raise OnChainMismatchError(
                "CCIP_BLOB_HASH_MISMATCH",
                "ENS ccip-blob digest does not match on-chain allowed_ccip_blob_hash",
            )
        if parsed_ens.ccip_blob_hex in (None, ""):
            raise OnChainMismatchError(
                "MISSING_CCIP_BLOB",
                "pq.recovery references ccip-blob but no pq.ccip_blob payload was supplied",
            )
        blob_hex = _require_str(parsed_ens.ccip_blob_hex, "parsed_ens.ccip_blob_hex")
        if (
            not blob_hex.startswith("0x")
            or len(blob_hex) < 4
            or len(blob_hex) % 2 != 0
            or not _HEX_STRICT_RE.fullmatch(blob_hex)
        ):
            raise EnvelopeAuthError("MALFORMED_ENVELOPE", "ccip_blob_hex must be 0x-prefixed even-length hex")
        actual_blob_sha256 = "0x" + hashlib.sha256(bytes.fromhex(blob_hex[2:])).hexdigest()
        if parsed_ens.recovery_blob_sha256 is None or not _constant_time_lower_eq(
            actual_blob_sha256,
            parsed_ens.recovery_blob_sha256,
        ):
            raise OnChainMismatchError(
                "CCIP_BLOB_HASH_MISMATCH",
                "Recomputed sha256(ccip_blob_hex) does not match parsed_ens.recovery_blob_sha256",
            )
        if expected_blob_hash is not None and not _constant_time_lower_eq(
            actual_blob_sha256,
            expected_blob_hash,
        ):
            raise OnChainMismatchError(
                "CCIP_BLOB_HASH_MISMATCH",
                "Recomputed sha256(ccip_blob_hex) does not match on-chain allowed_ccip_blob_hash",
            )
        if ccip_envelope_key is None:
            raise OnChainMismatchError(
                "MISSING_CCIP_KEY",
                "ccip_envelope_key is required to authenticate pq.ccip_blob fail-closed",
            )
        response_obj: dict[str, Any] = {
            "blobCount": 1,
            "blobHex": blob_hex,
        }
        if ccip_gateway_url is not None:
            response_obj["gatewayUrl"] = ccip_gateway_url
        verified_ccip_payload = verify_ccip_read_response(
            response_obj,
            ccip_envelope_key,
            expected_chain_id=chain_id,
            expected_account=account_addr,
            expected_pq_root=onchain_root,
            expected_ens_node=ens_node,
            expected_scheme=onchain_scheme,
            now=now,
        )
        hint_obj = verified_ccip_payload["recoveryHint"]
        hint_chain_id = (
            hint_obj["recoveryChainId"]
            if hint_obj.get("recoveryChainId") is not None
            else chain_id
        )
        if hint_chain_id != expected_recovery_chain_id:
            raise OnChainMismatchError(
                "RECOVERY_CHAIN_MISMATCH",
                f"CCIP single-blob recoveryChainId {hint_chain_id} != on-chain {expected_recovery_chain_id}",
            )
        hint_module = hint_obj.get("recoveryModule")
        if onchain_recovery_module is not None:
            if hint_module is None or not _constant_time_lower_eq(hint_module, onchain_recovery_module):
                raise OnChainMismatchError(
                    "RECOVERY_MODULE_MISMATCH",
                    "CCIP single-blob recoveryModule does not match on-chain recovery module",
                )
        elif hint_module is not None:
            raise OnChainMismatchError(
                "RECOVERY_UNEXPECTED",
                "CCIP single-blob specifies recoveryModule but on-chain account has none",
            )
    else:
        if onchain_recovery_module is not None:
            raise OnChainMismatchError(
                "RECOVERY_MISSING_IN_ENS",
                "On-chain account has a recovery module but ENS omitted pq.recovery",
            )

    return {
        "verified": True,
        "authoritativeSource": "onchain_state",
        "ensDiscoveryTrusted": False,
        "chainId": chain_id,
        "account": account_addr,
        "ensNode": ens_node,
        "scheme": onchain_scheme,
        "pqRoot": onchain_root,
        "verifier": verifier_addr,
        "recoveryMode": parsed_ens.recovery_kind,
        "recoveryModule": onchain_recovery_module,
        "ccipVerified": verified_ccip_payload is not None,
    }


def generate_parity_vectors() -> dict[str, Any]:
    """Generate the deterministic vectors shared with the TypeScript SDK."""
    key = bytes.fromhex("0123456789abcdef" * 4)
    nonce = bytes.fromhex("a0a1a2a3a4a5a6a7b0b1b2b3b4b5b6b7")
    chain_id = 11155111
    account = "0x1111111111111111111111111111111111111111"
    verifier = "0x2222222222222222222222222222222222222222"
    recovery_mod = "0x3333333333333333333333333333333333333333"
    owner = "0x4444444444444444444444444444444444444444"
    ens_node = "0x" + "55" * 32
    slh_root = "0x" + "aa" * 32
    erc8569_root = "0x" + "bb" * 32
    lean_root = "0x" + "cc" * 40

    aad_slh = build_aad(chain_id, account, slh_root, ens_node)
    aad_lean = build_aad(chain_id, account, lean_root, ens_node)
    generic_env = seal_envelope(
        key,
        b'{"hint":"opaque-v1"}',
        aad_slh,
        nonce=nonce,
        flags=FLAG_GENERIC,
    )
    ccip_blob = seal_ccip_single_blob(
        key,
        chain_id=chain_id,
        account_address=account,
        pq_root=erc8569_root,
        ens_node=ens_node,
        scheme="erc8569-quorum:0xcf61b5e4",
        recovery_hint={
            "recoveryModule": recovery_mod,
            "sealedBundleDigest": "0x" + "77" * 32,
        },
        nonce=nonce,
        issued_at=1798000000,
        expires_at=1800000000,
    )
    ccip_blob_hex = "0x" + ccip_blob.hex()
    ccip_blob_sha256 = "0x" + hashlib.sha256(ccip_blob).hexdigest()

    parsed_slh = parse_ensip5_records(
        {
            "pq.scheme": "slh-dsa-sha2-128s:v1",
            "pq.root": slh_root,
            "pq.recovery": f"eip155:{chain_id}:{recovery_mod}",
        }
    )
    res_slh = verify_against_onchain_state(
        parsed_slh,
        OnChainAccountState(
            chain_id=chain_id,
            account_address=account,
            ens_node=ens_node,
            ens_owner=owner,
            ens_expected_owner=owner,
            pq_root=slh_root,
            pq_scheme="slh-dsa-sha2-128s:v1",
            verifier_address=verifier,
            recovery_module=recovery_mod,
        ),
    )

    parsed_ccip = parse_ensip5_records(
        {
            "pq.scheme": "erc8569-quorum:0xcf61b5e4",
            "pq.root": erc8569_root,
            "pq.recovery": f"ccip-blob:v1:sha256={ccip_blob_sha256}",
            "pq.ccip_blob": ccip_blob_hex,
        }
    )
    res_ccip = verify_against_onchain_state(
        parsed_ccip,
        OnChainAccountState(
            chain_id=chain_id,
            account_address=account,
            ens_node=ens_node,
            ens_owner=owner,
            ens_expected_owner=owner,
            pq_root=erc8569_root,
            pq_scheme="erc8569-quorum:0xcf61b5e4",
            verifier_address=verifier,
            recovery_module=recovery_mod,
            allowed_ccip_blob_hash=ccip_blob_sha256,
        ),
        ccip_envelope_key=key,
        ccip_gateway_url="https://ccip.example.invalid/v1/blob",
        now=1799000000,
    )

    parsed_lean = parse_ensip5_records(
        {
            "pq.scheme": "leansphincs-160:v1",
            "pq.root": lean_root,
        }
    )
    res_lean = verify_against_onchain_state(
        parsed_lean,
        OnChainAccountState(
            chain_id=chain_id,
            account_address=account,
            ens_node=ens_node,
            ens_owner=owner,
            pq_root=lean_root,
            pq_scheme="leansphincs-160:v1",
            verifier_address=verifier,
            recovery_module=None,
        ),
    )

    def _capture_error(fn: Any) -> str:
        try:
            fn()
        except DiscoveryError as err:
            return err.code
        raise AssertionError("Expected DiscoveryError")

    negative_codes = {
        "schemeDowngrade": _capture_error(
            lambda: parse_ensip5_records({"pq.scheme": "ecdsa", "pq.root": slh_root})
        ),
        "guardianLeakList": _capture_error(
            lambda: parse_ensip5_records(
                {
                    "pq.scheme": "slh-dsa-sha2-128s:v1",
                    "pq.root": slh_root,
                    "pq.recovery": f"{account},{recovery_mod}",
                }
            )
        ),
        "spoofedRoot": _capture_error(
            lambda: verify_against_onchain_state(
                parsed_slh,
                OnChainAccountState(
                    chain_id=chain_id,
                    account_address=account,
                    ens_node=ens_node,
                    ens_owner=owner,
                    pq_root="0x" + "99" * 32,
                    pq_scheme="slh-dsa-sha2-128s:v1",
                    verifier_address=verifier,
                    recovery_module=recovery_mod,
                ),
            )
        ),
        "wrongChainAad": _capture_error(
            lambda: open_envelope(
                key,
                generic_env,
                build_aad(1, account, slh_root, ens_node),
                expected_flags=FLAG_GENERIC,
            )
        ),
        "ccipBlobDowngradeStripped": _capture_error(
            lambda: verify_against_onchain_state(
                parsed_slh,
                OnChainAccountState(
                    chain_id=chain_id,
                    account_address=account,
                    ens_node=ens_node,
                    ens_owner=owner,
                    pq_root=slh_root,
                    pq_scheme="slh-dsa-sha2-128s:v1",
                    verifier_address=verifier,
                    recovery_module=recovery_mod,
                    allowed_ccip_blob_hash=ccip_blob_sha256,
                ),
            )
        ),
        "percentEncodedGatewayLeak": _capture_error(
            lambda: validate_ccip_gateway_url("https://ccip.example.invalid/v1/%67uardian/0")
        ),
        "missingTimestampExpiringBlob": _capture_error(
            lambda: verify_against_onchain_state(
                parsed_ccip,
                OnChainAccountState(
                    chain_id=chain_id,
                    account_address=account,
                    ens_node=ens_node,
                    ens_owner=owner,
                    pq_root=erc8569_root,
                    pq_scheme="erc8569-quorum:0xcf61b5e4",
                    verifier_address=verifier,
                    recovery_module=recovery_mod,
                    allowed_ccip_blob_hash=ccip_blob_sha256,
                ),
                ccip_envelope_key=key,
            )
        ),
        "unsafeChainIdOverflow": _capture_error(
            lambda: parse_ensip5_records(
                {
                    "pq.scheme": "slh-dsa-sha2-128s:v1",
                    "pq.root": slh_root,
                    "pq.recovery": f"eip155:{1 << 53}:{recovery_mod}",
                }
            )
        ),
    }

    return {
        "aadSlhHex": "0x" + aad_slh.hex(),
        "aadLeanHex": "0x" + aad_lean.hex(),
        "genericEnvelopeHex": "0x" + generic_env.hex(),
        "ccipBlobHex": ccip_blob_hex,
        "ccipBlobSha256": ccip_blob_sha256,
        "verifiedSlh": res_slh,
        "verifiedCcip": res_ccip,
        "verifiedLean": res_lean,
        "negativeCodes": negative_codes,
    }


def main(argv: list[str] | None = None) -> int:
    args = sys.argv[1:] if argv is None else argv
    if args == ["--vectors"]:
        print(json.dumps(generate_parity_vectors(), sort_keys=True, indent=2))
        return 0
    print("Usage: python3 scripts/tools/ensip_pq_discovery.py --vectors", file=sys.stderr)
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
