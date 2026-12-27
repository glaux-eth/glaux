# SPDX-License-Identifier: MIT
"""Stdlib reference codecs and canonical vectors for WebAuthn L3 and RFC 9964."""

from __future__ import annotations

import argparse
import hashlib
import json
import struct
import sys
from dataclasses import dataclass
from typing import Any

COSE_KTY_EC2 = 2
COSE_KTY_AKP = 7

COSE_ALG_ES256 = -7
COSE_ALG_ML_DSA_44 = -48
COSE_ALG_ML_DSA_65 = -49
COSE_ALG_ML_DSA_87 = -50

COSE_CRV_P256 = 1

COSE_LABEL_KTY = 1
COSE_LABEL_ALG = 3
COSE_LABEL_CRV_OR_PUB = -1
COSE_LABEL_X_OR_PRIV = -2
COSE_LABEL_Y = -3

FLAG_UP = 0x01
FLAG_UV = 0x04
FLAG_BE = 0x08
FLAG_BS = 0x10
FLAG_AT = 0x40
FLAG_ED = 0x80

_ML_DSA_SPECS: dict[int, dict[str, Any]] = {
    COSE_ALG_ML_DSA_44: {
        "name": "ML-DSA-44",
        "pub_len": 1312,
        "sig_len": 2420,
        "spki_prefix": bytes.fromhex("30820532300b06096086480165030403110382052100"),
    },
    COSE_ALG_ML_DSA_65: {
        "name": "ML-DSA-65",
        "pub_len": 1952,
        "sig_len": 3309,
        "spki_prefix": bytes.fromhex("308207b2300b0609608648016503040312038207a100"),
    },
    COSE_ALG_ML_DSA_87: {
        "name": "ML-DSA-87",
        "pub_len": 2592,
        "sig_len": 4627,
        "spki_prefix": bytes.fromhex("30820a32300b060960864801650304031303820a2100"),
    },
}
ML_DSA_SPECS = {alg: spec.copy() for alg, spec in _ML_DSA_SPECS.items()}

P256_P = 0xFFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFF
P256_A = P256_P - 3
P256_B = 0x5AC635D8AA3A93E7B3EBBD55769886BC651D06B0CC53B0F63BCE3C3E27D2604B
P256_N = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551
P256_HALF_N = P256_N >> 1
P256_GX = 0x6B17D1F2E12C4247F8BCE6E563A440F277037D812DEB33A0F4A13945D898C296
P256_GY = 0x4FE342E2FE1A7F9B8EE7EB4A7C0F9E162BCE33576B315ECECBB6406837BF51F5

EIP7951_PRECOMPILE = "0x0000000000000000000000000000000000000100"
EIP7951_GAS = 6900
MAX_CBOR_DEPTH = 32
MAX_CREDENTIAL_ID_LEN = 1023


class CborError(ValueError):
    """Raised when CBOR encoding or strict decoding fails."""


class WebAuthnError(ValueError):
    """Raised when WebAuthn, COSE, or DER validation fails."""


def _is_strict_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _is_cbor_map_key(key: Any) -> bool:
    return _is_strict_int(key) or isinstance(key, (str, bytes))


def _encode_cbor_head(major: int, value: int) -> bytes:
    if value < 0 or value >= 1 << 64:
        raise CborError(f"CBOR unsigned argument out of uint64 range: {value}")
    prefix = major << 5
    if value < 24:
        return bytes([prefix | value])
    if value <= 0xFF:
        return bytes([prefix | 24, value])
    if value <= 0xFFFF:
        return struct.pack(">BH", prefix | 25, value)
    if value <= 0xFFFFFFFF:
        return struct.pack(">BI", prefix | 26, value)
    return struct.pack(">BQ", prefix | 27, value)


def encode_cbor(value: Any, *, _depth: int = 0) -> bytes:
    """Encode the supported CBOR types in RFC 8949 core deterministic order."""
    if not _is_strict_int(_depth) or not 0 <= _depth <= MAX_CBOR_DEPTH:
        raise CborError("CBOR encoding depth exceeded")
    if value is None:
        return b"\xf6"
    if isinstance(value, bool):
        return b"\xf5" if value else b"\xf4"
    if isinstance(value, int):
        return _encode_cbor_head(0, value) if value >= 0 else _encode_cbor_head(1, -1 - value)
    if isinstance(value, (bytes, bytearray)):
        return _encode_cbor_head(2, len(value)) + bytes(value)
    if isinstance(value, str):
        try:
            utf8 = value.encode("utf-8")
        except UnicodeEncodeError as exc:
            raise CborError("invalid unpaired surrogate in CBOR text string") from exc
        return _encode_cbor_head(3, len(utf8)) + utf8
    if isinstance(value, (list, tuple)):
        parts = [_encode_cbor_head(4, len(value))]
        parts.extend(encode_cbor(item, _depth=_depth + 1) for item in value)
        return b"".join(parts)
    if isinstance(value, dict):
        encoded_items: list[tuple[bytes, bytes]] = []
        seen_keys: set[bytes] = set()
        for key, item in value.items():
            if not _is_cbor_map_key(key):
                raise CborError(f"unsupported CBOR map key type: {type(key).__name__}")
            key_bytes = encode_cbor(key, _depth=_depth + 1)
            if key_bytes in seen_keys:
                raise CborError("duplicate encoded CBOR map key")
            seen_keys.add(key_bytes)
            encoded_items.append((key_bytes, encode_cbor(item, _depth=_depth + 1)))
        encoded_items.sort(key=lambda pair: pair[0])
        parts = [_encode_cbor_head(5, len(encoded_items))]
        for key_bytes, value_bytes in encoded_items:
            parts.extend((key_bytes, value_bytes))
        return b"".join(parts)
    raise CborError(f"unsupported CBOR value type: {type(value).__name__}")


def _read_cbor_arg(data: bytes, offset: int, ai: int) -> tuple[int, int]:
    if ai < 24:
        return ai, offset
    if ai == 31:
        raise CborError("indefinite-length CBOR items are rejected in strict mode")
    if ai > 27:
        raise CborError(f"reserved CBOR additional info: {ai}")
    size = 1 << (ai - 24)
    end = offset + size
    if end > len(data):
        raise CborError(f"truncated {size}-byte CBOR argument")
    value = int.from_bytes(data[offset:end], "big")
    minimum = 24 if size == 1 else 1 << (4 * size)
    if value < minimum:
        raise CborError(f"non-minimal CBOR integer encoding (ai={ai}, val={value})")
    return value, end


def decode_cbor_prefix(data: bytes, offset: int = 0, *, _depth: int = 0) -> tuple[Any, int]:
    """Decode one strict CBOR item from offset and return the next offset."""
    if not _is_strict_int(_depth) or not 0 <= _depth <= MAX_CBOR_DEPTH:
        raise CborError("CBOR nesting depth exceeded")
    if not isinstance(data, (bytes, bytearray)):
        raise CborError("CBOR input must be bytes")
    if not _is_strict_int(offset) or not 0 <= offset < len(data):
        raise CborError("unexpected end of CBOR input")
    head = data[offset]
    major = head >> 5
    ai = head & 0x1F
    pos = offset + 1

    if major == 6:
        raise CborError("CBOR tags are unsupported in strict WebAuthn/COSE mode")
    if major == 7:
        if ai == 20:
            return False, pos
        if ai == 21:
            return True, pos
        if ai == 22:
            return None, pos
        if ai == 31:
            raise CborError("unexpected CBOR break stop code")
        raise CborError(f"unsupported CBOR simple/float value (ai={ai})")

    arg, pos = _read_cbor_arg(data, pos, ai)
    if major == 0:
        return arg, pos
    if major == 1:
        return -1 - arg, pos

    limit = (len(data) - pos) // 2 if major == 5 else len(data) - pos
    if arg > limit:
        kind = ("byte string", "text string", "array", "map")[major - 2]
        raise CborError(f"truncated CBOR {kind}")
    if major == 2:
        return bytes(data[pos : pos + arg]), pos + arg
    if major == 3:
        try:
            return data[pos : pos + arg].decode("utf-8"), pos + arg
        except UnicodeDecodeError as exc:
            raise CborError("invalid UTF-8 in CBOR text string") from exc
    if major == 4:
        items = []
        for _ in range(arg):
            item, pos = decode_cbor_prefix(data, pos, _depth=_depth + 1)
            items.append(item)
        return items, pos

    result: dict[Any, Any] = {}
    seen_raw_keys: set[bytes] = set()
    for _ in range(arg):
        key, after_key = decode_cbor_prefix(data, pos, _depth=_depth + 1)
        if not _is_cbor_map_key(key):
            raise CborError(f"unsupported CBOR map key type: {type(key).__name__}")
        raw_key = bytes(data[pos:after_key])
        if raw_key in seen_raw_keys or key in result:
            raise CborError(f"duplicate CBOR map key: {key!r}")
        seen_raw_keys.add(raw_key)
        item, pos = decode_cbor_prefix(data, after_key, _depth=_depth + 1)
        result[key] = item
    return result, pos


def decode_cbor(data: bytes) -> Any:
    """Decode one strict CBOR item and reject trailing bytes."""
    if not isinstance(data, (bytes, bytearray)):
        raise CborError("CBOR input must be bytes")
    raw = bytes(data)
    value, next_offset = decode_cbor_prefix(raw)
    if next_offset != len(raw):
        raise CborError(f"trailing bytes after CBOR item ({len(raw) - next_offset} unexpected byte(s))")
    return value


def p256_is_on_curve(x: int, y: int) -> bool:
    """Check the affine P-256 curve equation and the canonical field bounds."""
    if not _is_strict_int(x) or not _is_strict_int(y):
        return False
    if not (0 <= x < P256_P and 0 <= y < P256_P):
        return False
    return (y * y) % P256_P == (pow(x, 3, P256_P) + P256_A * x + P256_B) % P256_P


def _p256_point_add(
    p1: tuple[int, int] | None, p2: tuple[int, int] | None
) -> tuple[int, int] | None:
    if p1 is None:
        return p2
    if p2 is None:
        return p1
    x1, y1 = p1
    x2, y2 = p2
    if x1 == x2:
        if (y1 + y2) % P256_P == 0:
            return None
        slope = ((3 * x1 * x1 + P256_A) * pow(2 * y1, -1, P256_P)) % P256_P
    else:
        slope = ((y2 - y1) * pow(x2 - x1, -1, P256_P)) % P256_P
    x3 = (slope * slope - x1 - x2) % P256_P
    y3 = (slope * (x1 - x3) - y1) % P256_P
    return x3, y3


def p256_scalar_mult_g(scalar: int) -> tuple[int, int]:
    """Compute scalar * G for deterministic test vectors using variable-time arithmetic."""
    if not _is_strict_int(scalar) or not 1 <= scalar < P256_N:
        raise WebAuthnError("P-256 scalar out of range [1, N-1]")
    result: tuple[int, int] | None = None
    addend: tuple[int, int] | None = (P256_GX, P256_GY)
    while scalar:
        if scalar & 1:
            result = _p256_point_add(result, addend)
        addend = _p256_point_add(addend, addend)
        scalar >>= 1
    if result is None:
        raise WebAuthnError("P-256 scalar multiplication produced point at infinity")
    return result


def _parse_der_uint(data: bytes, offset: int) -> tuple[int, int]:
    if offset + 2 > len(data):
        raise WebAuthnError("truncated ASN.1 DER INTEGER")
    if data[offset] != 0x02:
        raise WebAuthnError(f"expected ASN.1 INTEGER tag 0x02, got 0x{data[offset]:02x}")
    length = data[offset + 1]
    if length == 0 or length & 0x80:
        raise WebAuthnError("invalid ASN.1 DER INTEGER length")
    start = offset + 2
    end = start + length
    if end > len(data):
        raise WebAuthnError("truncated ASN.1 DER INTEGER body")
    raw = data[start:end]
    if raw[0] & 0x80:
        raise WebAuthnError("negative ASN.1 DER INTEGER in ECDSA signature")
    if length > 1 and raw[0] == 0 and not raw[1] & 0x80:
        raise WebAuthnError("non-minimal leading zero in ASN.1 DER INTEGER")
    return int.from_bytes(raw, "big"), end


def _encode_der_uint(value: int) -> bytes:
    raw = value.to_bytes((value.bit_length() + 7) // 8 or 1, "big")
    if raw[0] & 0x80:
        raw = b"\x00" + raw
    return bytes([0x02, len(raw)]) + raw


def es256_raw_to_der(raw_sig: bytes) -> bytes:
    """Encode a 64-byte raw ES256 r||s signature into strict ASN.1 DER."""
    if not isinstance(raw_sig, (bytes, bytearray)) or len(raw_sig) != 64:
        raise WebAuthnError("ES256 raw signature must be exactly 64 bytes")
    r = int.from_bytes(raw_sig[:32], "big")
    s = int.from_bytes(raw_sig[32:], "big")
    if not (1 <= r < P256_N and 1 <= s < P256_N):
        raise WebAuthnError("ES256 r or s out of range [1, N-1]")
    body = _encode_der_uint(r) + _encode_der_uint(s)
    return bytes([0x30, len(body)]) + body


def es256_der_to_raw(der_sig: bytes, *, reject_high_s: bool = False) -> bytes:
    """Convert strict ES256 DER to 64-byte r||s, normalizing high s by default."""
    if not isinstance(der_sig, (bytes, bytearray)):
        raise WebAuthnError("DER signature must be bytes")
    data = bytes(der_sig)
    if len(data) < 8:
        raise WebAuthnError("ASN.1 DER signature too short")
    if data[0] != 0x30:
        raise WebAuthnError(f"expected ASN.1 SEQUENCE tag 0x30, got 0x{data[0]:02x}")
    seq_len = data[1]
    if seq_len & 0x80 or 2 + seq_len != len(data):
        raise WebAuthnError("ASN.1 DER SEQUENCE length mismatch or trailing bytes")
    r, pos = _parse_der_uint(data, 2)
    s, pos = _parse_der_uint(data, pos)
    if pos != len(data):
        raise WebAuthnError("trailing bytes inside ASN.1 DER SEQUENCE")
    if not 1 <= r < P256_N:
        raise WebAuthnError("ES256 r out of range [1, N-1]")
    if not 1 <= s < P256_N:
        raise WebAuthnError("ES256 s out of range [1, N-1]")
    if s > P256_HALF_N:
        if reject_high_s:
            raise WebAuthnError("high-s ES256 signature rejected (strict low-s consumer policy)")
        s = P256_N - s
    return r.to_bytes(32, "big") + s.to_bytes(32, "big")


@dataclass(frozen=True)
class ParsedCosePublicKey:
    kty: int
    alg: int
    algorithm: str
    pub_bytes: bytes
    crv: int | None = None
    x: bytes | None = None
    y: bytes | None = None


def _ml_dsa_spec(alg: int) -> dict[str, Any]:
    spec = _ML_DSA_SPECS.get(alg) if _is_strict_int(alg) else None
    if spec is None:
        raise WebAuthnError(f"unsupported ML-DSA COSE alg: {alg}")
    return spec


def encode_spki_der_ml_dsa(alg: int, pub_bytes: bytes) -> bytes:
    """Wrap a raw ML-DSA public key in RFC 9881 SubjectPublicKeyInfo DER."""
    spec = _ml_dsa_spec(alg)
    if not isinstance(pub_bytes, (bytes, bytearray)) or len(pub_bytes) != spec["pub_len"]:
        raise WebAuthnError(f"{spec['name']} public key must be exactly {spec['pub_len']} bytes")
    return spec["spki_prefix"] + bytes(pub_bytes)


def decode_spki_der_ml_dsa(alg: int, der_bytes: bytes) -> bytes:
    """Extract a raw ML-DSA public key from exact RFC 9881 SubjectPublicKeyInfo DER."""
    spec = _ml_dsa_spec(alg)
    if not isinstance(der_bytes, (bytes, bytearray)):
        raise WebAuthnError("SPKI DER input must be bytes")
    raw_der = bytes(der_bytes)
    prefix = spec["spki_prefix"]
    if len(raw_der) != len(prefix) + spec["pub_len"] or not raw_der.startswith(prefix):
        raise WebAuthnError(f"invalid {spec['name']} SPKI DER encoding")
    return raw_der[len(prefix) :]


def encode_cose_akp_public_key(alg: int, pub_bytes: bytes) -> bytes:
    spec = _ml_dsa_spec(alg)
    if not isinstance(pub_bytes, (bytes, bytearray)) or len(pub_bytes) != spec["pub_len"]:
        raise WebAuthnError(f"{spec['name']} public key must be exactly {spec['pub_len']} bytes")
    return encode_cbor({
        COSE_LABEL_KTY: COSE_KTY_AKP,
        COSE_LABEL_ALG: alg,
        COSE_LABEL_CRV_OR_PUB: bytes(pub_bytes),
    })


def encode_cose_es256_public_key(x: bytes, y: bytes) -> bytes:
    if not isinstance(x, (bytes, bytearray)) or len(x) != 32:
        raise WebAuthnError("ES256 x coordinate must be exactly 32 bytes")
    if not isinstance(y, (bytes, bytearray)) or len(y) != 32:
        raise WebAuthnError("ES256 y coordinate must be exactly 32 bytes")
    if not p256_is_on_curve(int.from_bytes(x, "big"), int.from_bytes(y, "big")):
        raise WebAuthnError("ES256 (x, y) point is not on NIST P-256")
    return encode_cbor({
        COSE_LABEL_KTY: COSE_KTY_EC2,
        COSE_LABEL_ALG: COSE_ALG_ES256,
        COSE_LABEL_CRV_OR_PUB: COSE_CRV_P256,
        COSE_LABEL_X_OR_PRIV: bytes(x),
        COSE_LABEL_Y: bytes(y),
    })


_AKP_LABELS = {COSE_LABEL_KTY, COSE_LABEL_ALG, COSE_LABEL_CRV_OR_PUB}
_EC2_LABELS = _AKP_LABELS | {COSE_LABEL_X_OR_PRIV, COSE_LABEL_Y}


def parse_cose_public_key_map(cose_map: Any) -> ParsedCosePublicKey:
    """Validate an RFC 9964 AKP or classical ES256 COSE key map."""
    if not isinstance(cose_map, dict):
        raise WebAuthnError("COSE_Key must be a CBOR map")
    if any(not _is_strict_int(key) for key in cose_map):
        raise WebAuthnError("COSE_Key labels must be integers")
    kty = cose_map.get(COSE_LABEL_KTY)
    alg = cose_map.get(COSE_LABEL_ALG)
    if not _is_strict_int(kty):
        raise WebAuthnError(f"unsupported COSE key type (kty): {kty!r}")
    if not _is_strict_int(alg):
        raise WebAuthnError(f"unsupported COSE algorithm (alg): {alg!r}")

    if kty == COSE_KTY_AKP:
        spec = _ML_DSA_SPECS.get(alg)
        if spec is None:
            raise WebAuthnError(f"unsupported AKP COSE alg: {alg!r}")
        if COSE_LABEL_X_OR_PRIV in cose_map:
            raise WebAuthnError("private seed parameter (-2) must not appear in public AKP COSE_Key")
        extra = cose_map.keys() - _AKP_LABELS
        if extra:
            raise WebAuthnError(f"unexpected AKP COSE_Key labels: {sorted(extra, key=str)}")
        pub = cose_map.get(COSE_LABEL_CRV_OR_PUB)
        if not isinstance(pub, bytes):
            raise WebAuthnError("AKP public key (-1) must be a CBOR byte string")
        if len(pub) != spec["pub_len"]:
            raise WebAuthnError(
                f"{spec['name']} public key length mismatch: got {len(pub)}, expected {spec['pub_len']}"
            )
        return ParsedCosePublicKey(kty, alg, spec["name"], pub)

    if kty == COSE_KTY_EC2:
        if alg != COSE_ALG_ES256:
            raise WebAuthnError(f"unsupported EC2 COSE alg: {alg!r} (expected -7)")
        extra = cose_map.keys() - _EC2_LABELS
        if extra:
            raise WebAuthnError(f"unexpected EC2 COSE_Key labels: {sorted(extra, key=str)}")
        crv = cose_map.get(COSE_LABEL_CRV_OR_PUB)
        x = cose_map.get(COSE_LABEL_X_OR_PRIV)
        y = cose_map.get(COSE_LABEL_Y)
        if not _is_strict_int(crv) or crv != COSE_CRV_P256:
            raise WebAuthnError(f"unsupported EC2 curve: {crv!r} (expected 1 / P-256)")
        if not isinstance(x, bytes) or len(x) != 32:
            raise WebAuthnError("ES256 x (-2) must be a 32-byte string")
        if not isinstance(y, bytes) or len(y) != 32:
            raise WebAuthnError("ES256 y (-3) must be a 32-byte string")
        if not p256_is_on_curve(int.from_bytes(x, "big"), int.from_bytes(y, "big")):
            raise WebAuthnError("ES256 public key point is not on NIST P-256")
        return ParsedCosePublicKey(kty, alg, "ES256", x + y, crv, x, y)

    raise WebAuthnError(f"unsupported COSE key type (kty): {kty!r}")


def parse_cose_public_key(cose_bytes: bytes) -> ParsedCosePublicKey:
    return parse_cose_public_key_map(decode_cbor(cose_bytes))


@dataclass(frozen=True)
class ParsedAuthenticatorData:
    rp_id_hash: bytes
    flags: int
    sign_count: int
    aaguid: bytes | None
    credential_id: bytes | None
    cose_key_bytes: bytes | None
    public_key: ParsedCosePublicKey | None
    extensions: dict[Any, Any] | None


@dataclass(frozen=True)
class ParsedAttestationObject:
    fmt: str
    att_stmt: dict[Any, Any]
    auth_data_bytes: bytes
    auth_data: ParsedAuthenticatorData


def _check_backup_flags(flags: int) -> None:
    if flags & FLAG_BS and not flags & FLAG_BE:
        raise WebAuthnError("invalid authenticatorData flags: BS (0x10) cannot be set without BE (0x08)")


def encode_authenticator_data(
    rp_id_hash: bytes,
    flags: int,
    sign_count: int,
    *,
    aaguid: bytes | None = None,
    credential_id: bytes | None = None,
    cose_key_bytes: bytes | None = None,
    extensions: dict[Any, Any] | None = None,
) -> bytes:
    if not isinstance(rp_id_hash, (bytes, bytearray)) or len(rp_id_hash) != 32:
        raise WebAuthnError("rpIdHash must be exactly 32 bytes")
    if not _is_strict_int(flags) or not 0 <= flags <= 0xFF:
        raise WebAuthnError("flags must fit in uint8")
    _check_backup_flags(flags)
    if not _is_strict_int(sign_count) or not 0 <= sign_count <= 0xFFFFFFFF:
        raise WebAuthnError("signCount must fit in uint32")
    out = bytearray(rp_id_hash)
    out.extend(struct.pack(">BI", flags, sign_count))
    if flags & FLAG_AT:
        if not isinstance(aaguid, (bytes, bytearray)) or len(aaguid) != 16:
            raise WebAuthnError("aaguid must be exactly 16 bytes when AT flag is set")
        if not isinstance(credential_id, (bytes, bytearray)) or not 1 <= len(credential_id) <= MAX_CREDENTIAL_ID_LEN:
            raise WebAuthnError(f"credentialId length must be in [1, {MAX_CREDENTIAL_ID_LEN}]")
        if not isinstance(cose_key_bytes, (bytes, bytearray)) or not cose_key_bytes:
            raise WebAuthnError("cose_key_bytes is required when AT flag is set")
        parse_cose_public_key(cose_key_bytes)
        out.extend(aaguid)
        out.extend(struct.pack(">H", len(credential_id)))
        out.extend(credential_id)
        out.extend(cose_key_bytes)
    elif aaguid is not None or credential_id is not None or cose_key_bytes is not None:
        raise WebAuthnError("attestedCredentialData fields supplied without AT flag (0x40)")

    if flags & FLAG_ED:
        if not isinstance(extensions, dict):
            raise WebAuthnError("extensions map required when ED flag (0x80) is set")
        out.extend(encode_cbor(extensions))
    elif extensions is not None:
        raise WebAuthnError("extensions supplied without ED flag (0x80)")
    return bytes(out)


def parse_authenticator_data(
    auth_data: bytes, *, require_attested_credential: bool = True
) -> ParsedAuthenticatorData:
    """Parse WebAuthn L3 authenticatorData and extract the optional credentialPublicKey."""
    if not isinstance(auth_data, (bytes, bytearray)):
        raise WebAuthnError("authData must be bytes")
    raw = bytes(auth_data)
    if len(raw) < 37:
        raise WebAuthnError(f"authenticatorData too short: {len(raw)} bytes (minimum 37)")
    rp_id_hash = raw[:32]
    flags, sign_count = struct.unpack_from(">BI", raw, 32)
    _check_backup_flags(flags)
    pos = 37
    require_at = require_attested_credential is not False
    if require_at and not flags & FLAG_AT:
        raise WebAuthnError("authenticatorData missing AT flag (0x40); no credentialPublicKey")

    aaguid = credential_id = cose_key_bytes = public_key = None
    if flags & FLAG_AT:
        if pos + 18 > len(raw):
            raise WebAuthnError("truncated attestedCredentialData header")
        aaguid = raw[pos : pos + 16]
        pos += 16
        (cred_id_len,) = struct.unpack_from(">H", raw, pos)
        pos += 2
        if not 1 <= cred_id_len <= MAX_CREDENTIAL_ID_LEN:
            raise WebAuthnError(f"invalid credentialIdLength: {cred_id_len}")
        if pos + cred_id_len > len(raw):
            raise WebAuthnError("truncated credentialId in attestedCredentialData")
        credential_id = raw[pos : pos + cred_id_len]
        pos += cred_id_len
        cose_map, after_cose = decode_cbor_prefix(raw, pos)
        cose_key_bytes = raw[pos:after_cose]
        public_key = parse_cose_public_key_map(cose_map)
        pos = after_cose

    extensions = None
    if flags & FLAG_ED:
        extensions, pos = decode_cbor_prefix(raw, pos)
        if not isinstance(extensions, dict):
            raise WebAuthnError("authenticatorData extensions must be a CBOR map")
    if pos != len(raw):
        raise WebAuthnError(f"trailing bytes in authenticatorData ({len(raw) - pos} unexpected byte(s))")
    return ParsedAuthenticatorData(
        rp_id_hash, flags, sign_count, aaguid, credential_id, cose_key_bytes, public_key, extensions
    )


def encode_attestation_object(
    auth_data: bytes, *, fmt: str = "none", att_stmt: dict[Any, Any] | None = None
) -> bytes:
    if not isinstance(auth_data, (bytes, bytearray)):
        raise WebAuthnError("attestationObject authData must be bytes")
    if not isinstance(fmt, str) or not fmt:
        raise WebAuthnError("attestationObject fmt must be a non-empty string")
    stmt = {} if att_stmt is None else att_stmt
    if not isinstance(stmt, dict):
        raise WebAuthnError("attestationObject attStmt must be a map")
    if fmt == "none" and stmt:
        raise WebAuthnError("none attestation format requires empty attStmt")
    return encode_cbor({"fmt": fmt, "attStmt": stmt, "authData": bytes(auth_data)})


def parse_attestation_object(
    attestation_bytes: bytes, *, require_attested_credential: bool = True
) -> ParsedAttestationObject:
    """Extract credential data and preserve the attestation statement for the caller."""
    obj = decode_cbor(attestation_bytes)
    if not isinstance(obj, dict):
        raise WebAuthnError("attestationObject must be a CBOR map")
    extra = obj.keys() - {"fmt", "attStmt", "authData"}
    if extra:
        raise WebAuthnError(f"unexpected attestationObject keys: {sorted(extra, key=str)}")
    fmt = obj.get("fmt")
    att_stmt = obj.get("attStmt")
    auth_data_bytes = obj.get("authData")
    if not isinstance(fmt, str) or not fmt:
        raise WebAuthnError("attestationObject missing valid string 'fmt'")
    if not isinstance(att_stmt, dict):
        raise WebAuthnError("attestationObject missing valid map 'attStmt'")
    if fmt == "none" and att_stmt:
        raise WebAuthnError("none attestation format requires empty attStmt")
    if not isinstance(auth_data_bytes, bytes):
        raise WebAuthnError("attestationObject missing valid bytes 'authData'")
    auth_data = parse_authenticator_data(auth_data_bytes, require_attested_credential=require_attested_credential)
    return ParsedAttestationObject(fmt, att_stmt, auth_data_bytes, auth_data)


def _expand_deterministic_bytes(label: str, length: int) -> bytes:
    chunks = [hashlib.sha256(f"{label}:{counter}".encode()).digest() for counter in range((length + 31) // 32)]
    return b"".join(chunks)[:length]


def generate_vectors() -> dict[str, Any]:
    """Generate the canonical deterministic WebAuthn PQC probe vectors."""
    rp_id = "probe.glaux.example"
    rp_id_hash = hashlib.sha256(rp_id.encode("utf-8")).digest()
    flags = FLAG_UP | FLAG_UV | FLAG_AT
    aaguid = bytes.fromhex("00112233445566778899aabbccddeeff")
    common = {"rp_id": rp_id, "rp_id_hash_hex": rp_id_hash.hex(), "flags": flags}
    vectors: list[dict[str, Any]] = []

    for idx, (alg, spec) in enumerate(_ML_DSA_SPECS.items(), 1):
        pub = _expand_deterministic_bytes(f"webauthn-pqc-probe:{spec['name']}:pub", spec["pub_len"])
        cred_id = _expand_deterministic_bytes(f"webauthn-pqc-probe:{spec['name']}:cred", 32)
        cose_key = encode_cose_akp_public_key(alg, pub)
        auth_data = encode_authenticator_data(
            rp_id_hash, flags, idx, aaguid=aaguid, credential_id=cred_id, cose_key_bytes=cose_key
        )
        attestation = encode_attestation_object(auth_data)
        parsed = parse_attestation_object(attestation).auth_data.public_key
        assert parsed is not None
        spki_der = encode_spki_der_ml_dsa(alg, parsed.pub_bytes)
        vectors.append({
            "name": spec["name"],
            "cose_kty": COSE_KTY_AKP,
            "cose_alg": alg,
            **common,
            "sign_count": idx,
            "aaguid_hex": aaguid.hex(),
            "credential_id_hex": cred_id.hex(),
            "cose_key_len": len(cose_key),
            "cose_key_sha256_hex": hashlib.sha256(cose_key).hexdigest(),
            "auth_data_len": len(auth_data),
            "auth_data_sha256_hex": hashlib.sha256(auth_data).hexdigest(),
            "attestation_object_len": len(attestation),
            "attestation_object_sha256_hex": hashlib.sha256(attestation).hexdigest(),
            "pubkey_len": len(parsed.pub_bytes),
            "pubkey_sha256_hex": hashlib.sha256(parsed.pub_bytes).hexdigest(),
            "sig_wire_len": spec["sig_len"],
            "spki_der_len": len(spki_der),
            "spki_der_sha256_hex": hashlib.sha256(spki_der).hexdigest(),
        })

    seed = int.from_bytes(hashlib.sha256(b"webauthn-pqc-probe:ES256:scalar").digest(), "big")
    x_int, y_int = p256_scalar_mult_g((seed % (P256_N - 1)) + 1)
    x = x_int.to_bytes(32, "big")
    y = y_int.to_bytes(32, "big")
    cred_id = _expand_deterministic_bytes("webauthn-pqc-probe:ES256:cred", 32)
    cose = encode_cose_es256_public_key(x, y)
    auth_data = encode_authenticator_data(
        rp_id_hash, flags, 4, aaguid=aaguid, credential_id=cred_id, cose_key_bytes=cose
    )
    attestation = encode_attestation_object(auth_data)
    parsed = parse_attestation_object(attestation).auth_data.public_key
    assert parsed is not None
    r = (int.from_bytes(hashlib.sha256(b"webauthn-pqc-probe:ES256:r").digest(), "big") % (P256_N - 1)) + 1
    s_low = (int.from_bytes(hashlib.sha256(b"webauthn-pqc-probe:ES256:s").digest(), "big") % P256_HALF_N) + 1
    s_high = P256_N - s_low
    r_bytes = r.to_bytes(32, "big")
    der_low = es256_raw_to_der(r_bytes + s_low.to_bytes(32, "big"))
    der_high = es256_raw_to_der(r_bytes + s_high.to_bytes(32, "big"))
    vectors.append({
        "name": "ES256",
        "cose_kty": COSE_KTY_EC2,
        "cose_alg": COSE_ALG_ES256,
        "cose_crv": COSE_CRV_P256,
        **common,
        "sign_count": 4,
        "aaguid_hex": aaguid.hex(),
        "credential_id_hex": cred_id.hex(),
        "cose_key_len": len(cose),
        "cose_key_hex": cose.hex(),
        "auth_data_len": len(auth_data),
        "auth_data_hex": auth_data.hex(),
        "attestation_object_len": len(attestation),
        "attestation_object_hex": attestation.hex(),
        "pubkey_len": len(parsed.pub_bytes),
        "x_hex": x.hex(),
        "y_hex": y.hex(),
        "sig_raw_len": 64,
        "sig_der_wire_range": [8, 72],
        "eip7951": {
            "precompile": EIP7951_PRECOMPILE,
            "gas": EIP7951_GAS,
            "der_low_s_hex": der_low.hex(),
            "der_low_s_len": len(der_low),
            "der_high_s_hex": der_high.hex(),
            "der_high_s_len": len(der_high),
            "normalized_raw_64b_hex": es256_der_to_raw(der_high).hex(),
        },
    })
    return {
        "schema": "webauthn-pqc-cose-vectors/v1",
        "standards": {
            "webauthn": "W3C WebAuthn Level 3 (2026-08-25)",
            "cose_pqc": "RFC 9964 (AKP kty=7; ML-DSA-44=-48, ML-DSA-65=-49, ML-DSA-87=-50)",
            "cbor": "RFC 8949 Section 4.2 deterministic encoding & strict decoding",
            "evm_p256": f"EIP-7951 ({EIP7951_PRECOMPILE}, {EIP7951_GAS} gas)",
        },
        "pubKeyCredParams_probe_order": [COSE_ALG_ML_DSA_65, COSE_ALG_ML_DSA_44, COSE_ALG_ML_DSA_87, COSE_ALG_ES256],
        "vectors": vectors,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="WebAuthn L3 + RFC 9964 ML-DSA / ES256 COSE parser and vector CLI")
    parser.add_argument("--vectors", action="store_true", help="Emit deterministic JSON test vectors to stdout")
    args = parser.parse_args(argv)
    if args.vectors:
        print(json.dumps(generate_vectors(), indent=2))
        return 0
    parser.print_help()
    return 1


if __name__ == "__main__":
    sys.exit(main())
