# SPDX-License-Identifier: MIT
"""glaux-pq-seed-v1: deterministic PQ key derivation from 256-bit steel backups.

Reference implementation, Python standard library only. ``sdk/src/pqSeed.ts`` reproduces it byte for
byte, and ``sdk/test/pqSeed.test.ts`` runs this file to compare the two.

Security properties:

- Enforces 256-bit root entropy (32 bytes, a 2^128 Grover bound that matches NIST Category 1
  SLH-DSA-SHA2-128s). Rejects 128-bit / 12-word roots.
- Explicitly domain-separates raw BIP-39 24-word entropy (``bip39``) from SLIP-0039 33-word master
  secrets (``slip39``) to prevent silent collisions with legacy PBKDF2 / ECDSA trees.
- Supports optional per-wallet salt / stretched passphrase binding via HKDF-Extract with a
  domain-separated SHA-256 salt committing to (source_tag, root_32, wallet_salt). Rejects short salts
  (< 16 bytes) and short PINs for backup wrapping.
- Uses fixed-length binary framing (chain_scope: uint64be, account_idx: uint32be, rotation_epoch:
  uint32be) and splits SLH-DSA secret expansion (``/sk``, 32 B) from public PK.seed expansion
  (``/pk``, 16 B), so secret T(1) is never chained into public T(2).
- Returns mutable bytearray buffers for secret material so callers can wipe them immediately with
  ``zeroize()`` or ``ephemeral_buffer()``. Wiping is best effort: immutable copies and hashlib
  internals cannot be scrubbed from Python.

Raw BIP-39 entropy does not include the optional passphrase (25th word). A user who relies on one must
pass it as ``bip39_passphrase``, otherwise the steel plate alone derives the PQ reserve keys.

Usage::

    python3 scripts/tools/glaux_pq_seed.py --self-test
    python3 scripts/tools/glaux_pq_seed.py --vectors
"""

from __future__ import annotations

import argparse
import hashlib
import hmac
import json
import struct
import sys
import unicodedata
from collections.abc import Callable, Iterator
from contextlib import contextmanager

SPEC_VERSION = "glaux-pq-v1"
ROOT_ENTROPY_BYTES = 32
PRK_BYTES = 32
MIN_WALLET_SALT_BYTES = 16
SLH_DSA_128S_SK_BYTES = 32
SLH_DSA_128S_PK_SEED_BYTES = 16
SLH_DSA_128S_SEED_BYTES = 48
ML_DSA_65_SEED_BYTES = 32
LEANSPHINCS_SEED_BYTES = 32
LEANSPHINCS_N_BYTES = 20
LEANSPHINCS_KEYGEN_SEED_BYTES = 60
BIP39_PBKDF2_ITERATIONS = 2048
DEFAULT_GAP_LIMIT = 16
MAX_GAP_LIMIT = 64
MAX_SCAN_TOTAL = 1024
MIN_PASSPHRASE_LENGTH = 12
UINT32_MAX = 0xFFFFFFFF
UINT64_MAX = 0xFFFFFFFFFFFFFFFF

VALID_SOURCE_TAGS = ("bip39", "slip39")
_SCHEME_SLH_DSA_128S = b"slh-dsa-sha2-128s"
_SCHEME_ML_DSA_65 = b"ml-dsa-65"
_SCHEME_LEANSPHINCS_160 = b"lean-sphincs-160"


def _as_bytes(value: bytes | bytearray | memoryview, name: str) -> bytes:
    if not isinstance(value, (bytes, bytearray, memoryview)):
        raise TypeError(f"{name} must be bytes-like, got {type(value).__name__}")
    return bytes(value)


def _check_uint(value: int, maximum: int, name: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise TypeError(f"{name} must be an integer, got {type(value).__name__}")
    if value < 0 or value > maximum:
        raise ValueError(f"{name} out of range [0, {maximum}]: {value}")
    return value


def _check_source_tag(source_tag: str) -> bytes:
    if not isinstance(source_tag, str) or source_tag not in VALID_SOURCE_TAGS:
        raise ValueError(f"source_tag must be one of {VALID_SOURCE_TAGS}, got {source_tag!r}")
    return source_tag.encode("ascii")


def _check_root(root_32: bytes | bytearray | memoryview) -> bytes:
    raw = _as_bytes(root_32, "root_32")
    if len(raw) != ROOT_ENTROPY_BYTES:
        raise ValueError(
            f"root_32 must be exactly {ROOT_ENTROPY_BYTES} bytes (256-bit / 2^128 Grover bound), got {len(raw)} bytes"
        )
    return raw


def _check_prk(prk: bytes | bytearray | memoryview) -> bytes:
    raw = _as_bytes(prk, "prk")
    if len(raw) != PRK_BYTES:
        raise ValueError(f"prk must be exactly {PRK_BYTES} bytes, got {len(raw)} bytes")
    return raw


def hkdf_extract(salt: bytes | bytearray | memoryview, ikm: bytes | bytearray | memoryview) -> bytearray:
    """RFC 5869 HKDF-Extract using HMAC-SHA256."""
    salt_b = _as_bytes(salt, "salt")
    ikm_b = _as_bytes(ikm, "ikm")
    if len(salt_b) == 0:
        salt_b = b"\x00" * PRK_BYTES
    return bytearray(hmac.new(salt_b, ikm_b, hashlib.sha256).digest())


def hkdf_expand(
    prk: bytes | bytearray | memoryview,
    info: bytes | bytearray | memoryview,
    length: int,
) -> bytearray:
    """RFC 5869 HKDF-Expand using HMAC-SHA256."""
    prk_b = _check_prk(prk)
    info_b = _as_bytes(info, "info")
    if isinstance(length, bool) or not isinstance(length, int):
        raise TypeError("length must be an integer")
    if length <= 0 or length > 255 * PRK_BYTES:
        raise ValueError(f"length must be in 1..{255 * PRK_BYTES}, got {length}")

    out = bytearray(length)
    prev = b""
    offset = 0
    counter = 1
    while offset < length:
        prev = hmac.new(prk_b, prev + info_b + bytes((counter,)), hashlib.sha256).digest()
        take = min(len(prev), length - offset)
        out[offset : offset + take] = prev[:take]
        offset += take
        counter += 1
    return out


def zeroize(buf: bytearray | memoryview) -> None:
    """Overwrite a mutable byte buffer in-place with zeros.

    Rejects immutable bytes objects because Python bytes cannot be safely scrubbed in standard-library code.
    """
    if isinstance(buf, bytearray):
        for idx in range(len(buf)):
            buf[idx] = 0
        return
    if isinstance(buf, memoryview):
        if buf.readonly:
            raise TypeError("cannot zeroize a read-only memoryview")
        flat = buf.cast("B")
        for idx in range(len(flat)):
            flat[idx] = 0
        return
    raise TypeError(f"zeroize requires a mutable bytearray or writable memoryview, got {type(buf).__name__}")


@contextmanager
def ephemeral_buffer(buf: bytearray) -> Iterator[bytearray]:
    """Context manager that zeroizes the buffer on exit, also when the body raises."""
    if not isinstance(buf, bytearray):
        raise TypeError("ephemeral_buffer requires a bytearray")
    try:
        yield buf
    finally:
        zeroize(buf)


def _has_lone_surrogate(text: str) -> bool:
    return any(0xD800 <= ord(ch) <= 0xDFFF for ch in text)


def _is_forbidden_control_or_bom(ch: str) -> bool:
    cp = ord(ch)
    return cp <= 0x1F or (0x7F <= cp <= 0x9F) or cp == 0xFEFF


def _is_unicode_space_z(ch: str) -> bool:
    return unicodedata.category(ch).startswith("Z")


def _strip_unicode_z(text: str) -> str:
    start = 0
    end = len(text)
    while start < end and _is_unicode_space_z(text[start]):
        start += 1
    while end > start and _is_unicode_space_z(text[end - 1]):
        end -= 1
    return text[start:end]


def validate_backup_passphrase(passphrase: str) -> None:
    """Enforce the zero-short-PIN backup wrapping policy.

    Offline QR or seed wrappers must use a high-entropy passphrase or ML-KEM recovery key, never a short
    numeric PIN vulnerable to offline GPU search. ``validateBackupPassphrase`` of the TypeScript SDK applies
    the same Unicode rule.
    """
    if not isinstance(passphrase, str):
        raise TypeError("passphrase must be a string")
    if _has_lone_surrogate(passphrase):
        raise ValueError("passphrase contains invalid lone Unicode surrogate")
    if any(_is_forbidden_control_or_bom(ch) for ch in passphrase):
        raise ValueError("passphrase contains forbidden control or BOM character")
    stripped = _strip_unicode_z(passphrase)
    if len(stripped) < MIN_PASSPHRASE_LENGTH:
        raise ValueError(
            f"backup passphrase must be at least {MIN_PASSPHRASE_LENGTH} characters; short PIN wrapping is forbidden"
        )
    compact = [
        ch for ch in stripped if unicodedata.category(ch)[0] not in {"Z", "P", "S"} and unicodedata.category(ch) != "Cf"
    ]
    if compact and all(unicodedata.category(ch).startswith("N") for ch in compact):
        raise ValueError(
            "numeric-only PINs are forbidden for offline backup wrapping; "
            "use a high-entropy passphrase or ML-KEM recovery key"
        )
    visible = {ch for ch in stripped if not _is_unicode_space_z(ch) and unicodedata.category(ch) != "Cf"}
    if len(visible) < 6:
        raise ValueError("backup passphrase has insufficient character diversity; use a high-entropy passphrase")


def derive_argon2_salt(root_32: bytes | bytearray | memoryview, source_tag: str) -> bytearray:
    """Derive the unique 32-byte per-wallet salt for external Argon2id stretching.

    Computes SHA-256("glaux-pq-v1:argon2:" || source_tag || root_32).
    """
    root_b = _check_root(root_32)
    tag_b = _check_source_tag(source_tag)
    return bytearray(hashlib.sha256(b"glaux-pq-v1:argon2:" + tag_b + root_b).digest())


def derive_master_prk(
    root_32: bytes | bytearray | memoryview,
    source_tag: str,
    wallet_salt: bytes | bytearray | memoryview = b"",
    *,
    bip39_passphrase: str = "",
) -> bytearray:
    """Derive the 32-byte master PRK from 256-bit root entropy.

    Raw BIP-39 24-word entropy (``ENT``) excludes the optional BIP-39 25th-word passphrase unless it is
    supplied via ``bip39_passphrase`` (or bound into ``wallet_salt``). SLIP-0039 binds its passphrase inside
    the recovered master secret.

    - Without wallet_salt and without bip39_passphrase:
      R = HKDF-Extract(salt="glaux-pq-v1:nopw:" || source_tag, ikm=root_32)
    - With wallet_salt (>= 16 bytes) and without bip39_passphrase:
      S_pw = SHA-256("glaux-pq-v1:pw:" || source_tag || ":" || root_32
                     || uint32be(len(wallet_salt)) || wallet_salt)
      R = HKDF-Extract(salt=S_pw, ikm=root_32)
    - With non-empty bip39_passphrase (source_tag == "bip39" only):
      pw_salt = SHA-256("glaux-pq-v1:bip39-pw-salt:" || root_32)
      pw_dk   = PBKDF2-HMAC-SHA512(NFKD(bip39_passphrase), pw_salt, 2048, 32)
      S_bip39 = SHA-256("glaux-pq-v1:bip39-pw:" || root_32
                        || uint32be(32) || pw_dk
                        || uint32be(len(wallet_salt)) || wallet_salt)
      R = HKDF-Extract(salt=S_bip39, ikm=root_32)
    """
    root_b = _check_root(root_32)
    tag_b = _check_source_tag(source_tag)
    salt_b = _as_bytes(wallet_salt, "wallet_salt")

    if not isinstance(bip39_passphrase, str):
        raise TypeError("bip39_passphrase must be a string")
    if _has_lone_surrogate(bip39_passphrase):
        raise ValueError("bip39_passphrase contains invalid lone Unicode surrogate")
    if bip39_passphrase and source_tag != "bip39":
        raise ValueError(
            "bip39_passphrase is only valid with source_tag='bip39'; "
            "SLIP-0039 binds its passphrase inside the recovered master secret"
        )
    if 0 < len(salt_b) < MIN_WALLET_SALT_BYTES:
        raise ValueError(
            f"wallet_salt must be empty or at least {MIN_WALLET_SALT_BYTES} bytes (128 bits), got {len(salt_b)} bytes"
        )

    if bip39_passphrase:
        pw_norm = bytearray(unicodedata.normalize("NFKD", bip39_passphrase).encode("utf-8"))
        pw_salt = bytearray(hashlib.sha256(b"glaux-pq-v1:bip39-pw-salt:" + root_b).digest())
        pw_dk = bytearray(
            hashlib.pbkdf2_hmac("sha512", bytes(pw_norm), bytes(pw_salt), BIP39_PBKDF2_ITERATIONS, PRK_BYTES)
        )
        extract_salt = bytearray(
            hashlib.sha256(
                b"glaux-pq-v1:bip39-pw:"
                + root_b
                + struct.pack(">I", len(pw_dk))
                + bytes(pw_dk)
                + struct.pack(">I", len(salt_b))
                + salt_b
            ).digest()
        )
        try:
            return hkdf_extract(extract_salt, root_b)
        finally:
            zeroize(pw_norm)
            zeroize(pw_salt)
            zeroize(pw_dk)
            zeroize(extract_salt)

    if len(salt_b) == 0:
        return hkdf_extract(b"glaux-pq-v1:nopw:" + tag_b, root_b)

    extract_salt = bytearray(
        hashlib.sha256(
            b"glaux-pq-v1:pw:" + tag_b + b":" + root_b + struct.pack(">I", len(salt_b)) + salt_b
        ).digest()
    )
    try:
        return hkdf_extract(extract_salt, root_b)
    finally:
        zeroize(extract_salt)


def _build_context(scheme_tag: bytes, chain_scope: int, account_idx: int, rotation_epoch: int) -> bytes:
    scope = _check_uint(chain_scope, UINT64_MAX, "chain_scope")
    acct = _check_uint(account_idx, UINT32_MAX, "account_idx")
    epoch = _check_uint(rotation_epoch, UINT32_MAX, "rotation_epoch")
    return b"glaux-pq-v1/" + scheme_tag + b"/" + struct.pack(">QII", scope, acct, epoch)


def derive_slh_dsa_128s_pk_seed(
    prk: bytes | bytearray | memoryview,
    chain_scope: int,
    account_idx: int,
    rotation_epoch: int = 0,
) -> bytearray:
    """Derive only the 16-byte public PK.seed under the isolated '/pk' label."""
    ctx = _build_context(_SCHEME_SLH_DSA_128S, chain_scope, account_idx, rotation_epoch)
    return hkdf_expand(prk, ctx + b"/pk", SLH_DSA_128S_PK_SEED_BYTES)


def derive_slh_dsa_128s_seed(
    prk: bytes | bytearray | memoryview,
    chain_scope: int,
    account_idx: int,
    rotation_epoch: int = 0,
) -> bytearray:
    """Derive the 48-byte FIPS 205 SLH-DSA-SHA2-128s seed.

    Layout: SK.seed[16] || SK.prf[16] || PK.seed[16]. Uses disjoint HKDF-Expand labels '/sk' (32 B) and
    '/pk' (16 B) so the secret T(1) block is never chained into public PK.seed.
    """
    ctx = _build_context(_SCHEME_SLH_DSA_128S, chain_scope, account_idx, rotation_epoch)
    sk_part = hkdf_expand(prk, ctx + b"/sk", SLH_DSA_128S_SK_BYTES)
    pk_seed = hkdf_expand(prk, ctx + b"/pk", SLH_DSA_128S_PK_SEED_BYTES)
    seed = bytearray(SLH_DSA_128S_SEED_BYTES)
    seed[0:SLH_DSA_128S_SK_BYTES] = sk_part
    seed[SLH_DSA_128S_SK_BYTES:SLH_DSA_128S_SEED_BYTES] = pk_seed
    zeroize(sk_part)
    zeroize(pk_seed)
    return seed


def derive_ml_dsa_65_seed(
    prk: bytes | bytearray | memoryview,
    chain_scope: int,
    account_idx: int,
    rotation_epoch: int = 0,
) -> bytearray:
    """Derive the 32-byte FIPS 204 ML-DSA-65 seed (xi)."""
    ctx = _build_context(_SCHEME_ML_DSA_65, chain_scope, account_idx, rotation_epoch)
    return hkdf_expand(prk, ctx + b"/sk", ML_DSA_65_SEED_BYTES)


def derive_leansphincs_seed(
    prk: bytes | bytearray | memoryview,
    chain_scope: int,
    account_idx: int,
    rotation_epoch: int = 0,
) -> bytearray:
    """Derive the 32-byte leanSPHINCS-160 master subseed (backwards reference)."""
    ctx = _build_context(_SCHEME_LEANSPHINCS_160, chain_scope, account_idx, rotation_epoch)
    return hkdf_expand(prk, ctx + b"/sk", LEANSPHINCS_SEED_BYTES)


def derive_leansphincs_pk_seed(
    prk: bytes | bytearray | memoryview,
    chain_scope: int,
    account_idx: int,
    rotation_epoch: int = 0,
) -> bytearray:
    """Derive only the 20-byte leanSPHINCS-160 (n=20) public PK.seed under '/pk'."""
    ctx = _build_context(_SCHEME_LEANSPHINCS_160, chain_scope, account_idx, rotation_epoch)
    return hkdf_expand(prk, ctx + b"/pk", LEANSPHINCS_N_BYTES)


def derive_leansphincs_keygen_seeds(
    prk: bytes | bytearray | memoryview,
    chain_scope: int,
    account_idx: int,
    rotation_epoch: int = 0,
) -> tuple[bytearray, bytearray, bytearray]:
    """Derive explicit 3x20 B leanSPHINCS-160 (n=20) keygen inputs.

    Uses disjoint HKDF-Expand labels so secret material never chains into PK.seed:

    - sk_seed_20b = HKDF-Expand(PRK, ctx("lean-sphincs-160") || "/sk-seed", 20)
    - sk_prf_20b  = HKDF-Expand(PRK, ctx("lean-sphincs-160") || "/sk-prf", 20)
    - pk_seed_20b = HKDF-Expand(PRK, ctx("lean-sphincs-160") || "/pk", 20)
    """
    ctx = _build_context(_SCHEME_LEANSPHINCS_160, chain_scope, account_idx, rotation_epoch)
    sk_seed = hkdf_expand(prk, ctx + b"/sk-seed", LEANSPHINCS_N_BYTES)
    sk_prf = hkdf_expand(prk, ctx + b"/sk-prf", LEANSPHINCS_N_BYTES)
    pk_seed = hkdf_expand(prk, ctx + b"/pk", LEANSPHINCS_N_BYTES)
    return sk_seed, sk_prf, pk_seed


def derive_leansphincs_60b_seed(
    prk: bytes | bytearray | memoryview,
    chain_scope: int,
    account_idx: int,
    rotation_epoch: int = 0,
) -> bytearray:
    """Derive the concatenated 60-byte leanSPHINCS-160 keygen seed.

    Layout: SK.seed[20] || SK.prf[20] || PK.seed[20].
    """
    sk_seed, sk_prf, pk_seed = derive_leansphincs_keygen_seeds(prk, chain_scope, account_idx, rotation_epoch)
    out = bytearray(LEANSPHINCS_KEYGEN_SEED_BYTES)
    out[0:LEANSPHINCS_N_BYTES] = sk_seed
    out[LEANSPHINCS_N_BYTES : 2 * LEANSPHINCS_N_BYTES] = sk_prf
    out[2 * LEANSPHINCS_N_BYTES : LEANSPHINCS_KEYGEN_SEED_BYTES] = pk_seed
    zeroize(sk_seed)
    zeroize(sk_prf)
    zeroize(pk_seed)
    return out


def _gap_entry(prk: bytes, scope: int, account_idx: int, epoch: int) -> dict[str, object]:
    """Describe one scanned account by its public PK.seed only."""
    return {
        "chain_scope": scope,
        "account_idx": account_idx,
        "rotation_epoch": epoch,
        "pk_seed_hex": derive_slh_dsa_128s_pk_seed(prk, scope, account_idx, epoch).hex(),
    }


def scan_account_gap(
    prk: bytes | bytearray | memoryview,
    chain_scope: int,
    gap_limit: int = DEFAULT_GAP_LIMIT,
    *,
    rotation_epoch: int = 0,
    is_active: Callable[[dict[str, object]], bool] | None = None,
) -> list[dict[str, object]]:
    """Scan hardened PQ account indices with a bounded recovery gap-limit.

    - Without ``is_active``: returns the deterministic candidate window for ``account_idx`` in
      ``0 .. gap_limit - 1`` (default ``0..15``), exposing only the public ``/pk`` seed (never secret
      ``/sk`` material).
    - With ``is_active``: scans forward from ``account_idx = 0``, returning all active entries until
      ``gap_limit`` consecutive inactive indices are seen (bounded by MAX_SCAN_TOTAL).
    """
    prk_b = _check_prk(prk)
    scope = _check_uint(chain_scope, UINT64_MAX, "chain_scope")
    epoch = _check_uint(rotation_epoch, UINT32_MAX, "rotation_epoch")
    limit = _check_uint(gap_limit, MAX_GAP_LIMIT, "gap_limit")
    if limit == 0:
        raise ValueError("gap_limit must be >= 1")
    if is_active is not None and not callable(is_active):
        raise TypeError("is_active must be callable or None")

    if is_active is None:
        return [_gap_entry(prk_b, scope, idx, epoch) for idx in range(limit)]

    found: list[dict[str, object]] = []
    consecutive_empty = 0
    idx = 0
    while consecutive_empty < limit and idx < MAX_SCAN_TOTAL:
        entry = _gap_entry(prk_b, scope, idx, epoch)
        if is_active(entry):
            found.append(entry)
            consecutive_empty = 0
        else:
            consecutive_empty += 1
        idx += 1
    return found


def build_vectors() -> dict[str, object]:
    """Build the deterministic cross-language KAT vectors from fixed public inputs."""
    root_a = bytes(range(32))
    salt_a = bytes(range(0xA0, 0xB0))

    cases_spec = [
        ("bip39_nopw_global_0_0", root_a, "bip39", b"", "", 0, 0, 0),
        ("slip39_nopw_global_0_0", root_a, "slip39", b"", "", 0, 0, 0),
        ("bip39_salted_global_0_0", root_a, "bip39", salt_a, "", 0, 0, 0),
        ("slip39_salted_mainnet_1_2", root_a, "slip39", salt_a, "", 1, 1, 2),
        ("bip39_nopw_sepolia_15_0", root_a, "bip39", b"", "", 11155111, 15, 0),
        ("bip39_passphrase_global_0_0", root_a, "bip39", b"", "correct-horse-battery-staple-92!", 0, 0, 0),
    ]

    cases: list[dict[str, object]] = []
    for name, root, tag, salt, bip39_pw, scope, acct, epoch in cases_spec:
        with (
            ephemeral_buffer(derive_master_prk(root, tag, salt, bip39_passphrase=bip39_pw)) as prk,
            ephemeral_buffer(derive_slh_dsa_128s_seed(prk, scope, acct, epoch)) as slh_seed,
            ephemeral_buffer(derive_ml_dsa_65_seed(prk, scope, acct, epoch)) as ml_seed,
            ephemeral_buffer(derive_leansphincs_seed(prk, scope, acct, epoch)) as lean_seed,
            ephemeral_buffer(derive_leansphincs_60b_seed(prk, scope, acct, epoch)) as lean_60b,
            ephemeral_buffer(derive_argon2_salt(root, tag)) as a2_salt,
        ):
            cases.append(
                {
                    "name": name,
                    "source_tag": tag,
                    "root_entropy_hex": root.hex(),
                    "wallet_salt_hex": salt.hex(),
                    "bip39_passphrase": bip39_pw,
                    "chain_scope": scope,
                    "account_idx": acct,
                    "rotation_epoch": epoch,
                    "argon2_salt_hex": a2_salt.hex(),
                    "master_prk_hex": prk.hex(),
                    "slh_dsa_128s_seed_hex": slh_seed.hex(),
                    "slh_sk_seed_hex": slh_seed[0:16].hex(),
                    "slh_sk_prf_hex": slh_seed[16:32].hex(),
                    "slh_pk_seed_hex": slh_seed[32:48].hex(),
                    "ml_dsa_65_seed_hex": ml_seed.hex(),
                    "leansphincs_seed_hex": lean_seed.hex(),
                    "leansphincs_keygen_seed_60b_hex": lean_60b.hex(),
                    "leansphincs_sk_seed_20b_hex": lean_60b[0:20].hex(),
                    "leansphincs_sk_prf_20b_hex": lean_60b[20:40].hex(),
                    "leansphincs_pk_seed_20b_hex": lean_60b[40:60].hex(),
                }
            )

    with ephemeral_buffer(derive_master_prk(root_a, "bip39", b"")) as prk_gap:
        gap_window = scan_account_gap(prk_gap, 0, gap_limit=DEFAULT_GAP_LIMIT)

    return {
        "spec": SPEC_VERSION,
        "grover_bound_bits": 128,
        "root_entropy_bytes": ROOT_ENTROPY_BYTES,
        "cases": cases,
        "gap_scan_default": gap_window,
    }


def _check(condition: bool, message: str) -> None:
    # Not `assert`: the self-test must keep its checks under `python -O`.
    if not condition:
        raise RuntimeError(message)


def _run_self_test() -> None:
    root = bytes(range(32))
    prk_bip = derive_master_prk(root, "bip39", b"")
    prk_bip_pw = derive_master_prk(root, "bip39", b"", bip39_passphrase="correct-horse-battery-staple-92!")
    prk_slip = derive_master_prk(root, "slip39", b"")
    _check(prk_bip != prk_slip, "bip39 and slip39 PRKs must be domain-separated")
    _check(prk_bip != prk_bip_pw, "bip39_passphrase must alter master PRK")

    slh = derive_slh_dsa_128s_seed(prk_bip, 0, 0, 0)
    pk_only = derive_slh_dsa_128s_pk_seed(prk_bip, 0, 0, 0)
    _check(len(slh) == SLH_DSA_128S_SEED_BYTES, "unexpected SLH-DSA-128s seed length")
    _check(slh[32:48] == pk_only, "SLH-DSA PK.seed mismatch")

    lean_60 = derive_leansphincs_60b_seed(prk_bip, 0, 0, 0)
    lean_pk = derive_leansphincs_pk_seed(prk_bip, 0, 0, 0)
    _check(
        len(lean_60) == LEANSPHINCS_KEYGEN_SEED_BYTES and lean_60[40:60] == lean_pk,
        "leanSPHINCS-160 3x20 B split mismatch",
    )

    # Confirm split /pk does NOT match naive chained 48-byte HKDF-Expand
    ctx = _build_context(_SCHEME_SLH_DSA_128S, 0, 0, 0)
    naive = hkdf_expand(prk_bip, ctx + b"/sk", 48)
    _check(slh[32:48] != naive[32:48], "PK.seed must not chain from /sk T(1)")

    gap = scan_account_gap(prk_bip, 0, gap_limit=16)
    _check(len(gap) == 16 and gap[0]["pk_seed_hex"] == pk_only.hex(), "scan_account_gap self-test mismatch")

    for buf in (slh, pk_only, lean_60, lean_pk, prk_bip, prk_bip_pw, prk_slip, naive):
        zeroize(buf)
    _check(not any(slh) and not any(prk_bip), "zeroize failed")

    try:
        validate_backup_passphrase("123456")
    except ValueError:
        pass
    else:
        raise RuntimeError("short numeric PIN must be rejected")

    print("SELF-TEST PASS")


def main(argv: list[str] | None = None) -> int:
    """Run the command line on `argv` and return its exit code."""
    parser = argparse.ArgumentParser(description="glaux-pq-seed-v1 deterministic PQ seed derivation CLI")
    parser.add_argument("--vectors", action="store_true", help="Emit canonical KAT vectors as JSON")
    parser.add_argument("--self-test", action="store_true", help="Run built-in verification checks")
    args = parser.parse_args(argv)

    if not args.vectors and not args.self_test:
        parser.print_help()
        return 0
    if args.self_test:
        _run_self_test()
    if args.vectors:
        print(json.dumps(build_vectors(), indent=2, sort_keys=False))
    return 0


if __name__ == "__main__":
    sys.exit(main())
