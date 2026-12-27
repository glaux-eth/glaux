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
import inspect
import json
import re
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


def _unicode_range_pattern(ranges: str) -> re.Pattern[str]:
    parts = []
    for code_range in ranges.split():
        endpoints = (re.escape(chr(int(code, 16))) for code in code_range.split("-"))
        parts.append("-".join(endpoints))
    return re.compile("[" + "".join(parts) + "]")


# Unicode 15.0 code point ranges (inclusive), shared with the cross-language reference.
# Derived from General_Category and Default_Ignorable_Code_Point. Pinning the assigned
# repertoire keeps NFKD stable. Pinning the policy classes keeps validation independent
# of the runtime Unicode database.
_UNICODE_15_ASSIGNED = _unicode_range_pattern("""
0-377 37a-37f 384-38a 38c 38e-3a1 3a3-52f 531-556 559-58a 58d-58f 591-5c7 5d0-5ea 5ef-5f4 600-70d
70f-74a 74d-7b1 7c0-7fa 7fd-82d 830-83e 840-85b 85e 860-86a 870-88e 890-891 898-983 985-98c 98f-990
993-9a8 9aa-9b0 9b2 9b6-9b9 9bc-9c4 9c7-9c8 9cb-9ce 9d7 9dc-9dd 9df-9e3 9e6-9fe a01-a03 a05-a0a
a0f-a10 a13-a28 a2a-a30 a32-a33 a35-a36 a38-a39 a3c a3e-a42 a47-a48 a4b-a4d a51 a59-a5c a5e a66-a76
a81-a83 a85-a8d a8f-a91 a93-aa8 aaa-ab0 ab2-ab3 ab5-ab9 abc-ac5 ac7-ac9 acb-acd ad0 ae0-ae3 ae6-af1
af9-aff b01-b03 b05-b0c b0f-b10 b13-b28 b2a-b30 b32-b33 b35-b39 b3c-b44 b47-b48 b4b-b4d b55-b57
b5c-b5d b5f-b63 b66-b77 b82-b83 b85-b8a b8e-b90 b92-b95 b99-b9a b9c b9e-b9f ba3-ba4 ba8-baa bae-bb9
bbe-bc2 bc6-bc8 bca-bcd bd0 bd7 be6-bfa c00-c0c c0e-c10 c12-c28 c2a-c39 c3c-c44 c46-c48 c4a-c4d
c55-c56 c58-c5a c5d c60-c63 c66-c6f c77-c8c c8e-c90 c92-ca8 caa-cb3 cb5-cb9 cbc-cc4 cc6-cc8 cca-ccd
cd5-cd6 cdd-cde ce0-ce3 ce6-cef cf1-cf3 d00-d0c d0e-d10 d12-d44 d46-d48 d4a-d4f d54-d63 d66-d7f
d81-d83 d85-d96 d9a-db1 db3-dbb dbd dc0-dc6 dca dcf-dd4 dd6 dd8-ddf de6-def df2-df4 e01-e3a e3f-e5b
e81-e82 e84 e86-e8a e8c-ea3 ea5 ea7-ebd ec0-ec4 ec6 ec8-ece ed0-ed9 edc-edf f00-f47 f49-f6c f71-f97
f99-fbc fbe-fcc fce-fda 1000-10c5 10c7 10cd 10d0-1248 124a-124d 1250-1256 1258 125a-125d 1260-1288
128a-128d 1290-12b0 12b2-12b5 12b8-12be 12c0 12c2-12c5 12c8-12d6 12d8-1310 1312-1315 1318-135a
135d-137c 1380-1399 13a0-13f5 13f8-13fd 1400-169c 16a0-16f8 1700-1715 171f-1736 1740-1753 1760-176c
176e-1770 1772-1773 1780-17dd 17e0-17e9 17f0-17f9 1800-1819 1820-1878 1880-18aa 18b0-18f5 1900-191e
1920-192b 1930-193b 1940 1944-196d 1970-1974 1980-19ab 19b0-19c9 19d0-19da 19de-1a1b 1a1e-1a5e
1a60-1a7c 1a7f-1a89 1a90-1a99 1aa0-1aad 1ab0-1ace 1b00-1b4c 1b50-1b7e 1b80-1bf3 1bfc-1c37 1c3b-1c49
1c4d-1c88 1c90-1cba 1cbd-1cc7 1cd0-1cfa 1d00-1f15 1f18-1f1d 1f20-1f45 1f48-1f4d 1f50-1f57 1f59 1f5b
1f5d 1f5f-1f7d 1f80-1fb4 1fb6-1fc4 1fc6-1fd3 1fd6-1fdb 1fdd-1fef 1ff2-1ff4 1ff6-1ffe 2000-2064
2066-2071 2074-208e 2090-209c 20a0-20c0 20d0-20f0 2100-218b 2190-2426 2440-244a 2460-2b73 2b76-2b95
2b97-2cf3 2cf9-2d25 2d27 2d2d 2d30-2d67 2d6f-2d70 2d7f-2d96 2da0-2da6 2da8-2dae 2db0-2db6 2db8-2dbe
2dc0-2dc6 2dc8-2dce 2dd0-2dd6 2dd8-2dde 2de0-2e5d 2e80-2e99 2e9b-2ef3 2f00-2fd5 2ff0-2ffb 3000-303f
3041-3096 3099-30ff 3105-312f 3131-318e 3190-31e3 31f0-321e 3220-a48c a490-a4c6 a4d0-a62b a640-a6f7
a700-a7ca a7d0-a7d1 a7d3 a7d5-a7d9 a7f2-a82c a830-a839 a840-a877 a880-a8c5 a8ce-a8d9 a8e0-a953
a95f-a97c a980-a9cd a9cf-a9d9 a9de-a9fe aa00-aa36 aa40-aa4d aa50-aa59 aa5c-aac2 aadb-aaf6 ab01-ab06
ab09-ab0e ab11-ab16 ab20-ab26 ab28-ab2e ab30-ab6b ab70-abed abf0-abf9 ac00-d7a3 d7b0-d7c6 d7cb-d7fb
e000-fa6d fa70-fad9 fb00-fb06 fb13-fb17 fb1d-fb36 fb38-fb3c fb3e fb40-fb41 fb43-fb44 fb46-fbc2
fbd3-fd8f fd92-fdc7 fdcf fdf0-fe19 fe20-fe52 fe54-fe66 fe68-fe6b fe70-fe74 fe76-fefc feff ff01-ffbe
ffc2-ffc7 ffca-ffcf ffd2-ffd7 ffda-ffdc ffe0-ffe6 ffe8-ffee fff9-fffd 10000-1000b 1000d-10026
10028-1003a 1003c-1003d 1003f-1004d 10050-1005d 10080-100fa 10100-10102 10107-10133 10137-1018e
10190-1019c 101a0 101d0-101fd 10280-1029c 102a0-102d0 102e0-102fb 10300-10323 1032d-1034a
10350-1037a 10380-1039d 1039f-103c3 103c8-103d5 10400-1049d 104a0-104a9 104b0-104d3 104d8-104fb
10500-10527 10530-10563 1056f-1057a 1057c-1058a 1058c-10592 10594-10595 10597-105a1 105a3-105b1
105b3-105b9 105bb-105bc 10600-10736 10740-10755 10760-10767 10780-10785 10787-107b0 107b2-107ba
10800-10805 10808 1080a-10835 10837-10838 1083c 1083f-10855 10857-1089e 108a7-108af 108e0-108f2
108f4-108f5 108fb-1091b 1091f-10939 1093f 10980-109b7 109bc-109cf 109d2-10a03 10a05-10a06
10a0c-10a13 10a15-10a17 10a19-10a35 10a38-10a3a 10a3f-10a48 10a50-10a58 10a60-10a9f 10ac0-10ae6
10aeb-10af6 10b00-10b35 10b39-10b55 10b58-10b72 10b78-10b91 10b99-10b9c 10ba9-10baf 10c00-10c48
10c80-10cb2 10cc0-10cf2 10cfa-10d27 10d30-10d39 10e60-10e7e 10e80-10ea9 10eab-10ead 10eb0-10eb1
10efd-10f27 10f30-10f59 10f70-10f89 10fb0-10fcb 10fe0-10ff6 11000-1104d 11052-11075 1107f-110c2
110cd 110d0-110e8 110f0-110f9 11100-11134 11136-11147 11150-11176 11180-111df 111e1-111f4
11200-11211 11213-11241 11280-11286 11288 1128a-1128d 1128f-1129d 1129f-112a9 112b0-112ea
112f0-112f9 11300-11303 11305-1130c 1130f-11310 11313-11328 1132a-11330 11332-11333 11335-11339
1133b-11344 11347-11348 1134b-1134d 11350 11357 1135d-11363 11366-1136c 11370-11374 11400-1145b
1145d-11461 11480-114c7 114d0-114d9 11580-115b5 115b8-115dd 11600-11644 11650-11659 11660-1166c
11680-116b9 116c0-116c9 11700-1171a 1171d-1172b 11730-11746 11800-1183b 118a0-118f2 118ff-11906
11909 1190c-11913 11915-11916 11918-11935 11937-11938 1193b-11946 11950-11959 119a0-119a7
119aa-119d7 119da-119e4 11a00-11a47 11a50-11aa2 11ab0-11af8 11b00-11b09 11c00-11c08 11c0a-11c36
11c38-11c45 11c50-11c6c 11c70-11c8f 11c92-11ca7 11ca9-11cb6 11d00-11d06 11d08-11d09 11d0b-11d36
11d3a 11d3c-11d3d 11d3f-11d47 11d50-11d59 11d60-11d65 11d67-11d68 11d6a-11d8e 11d90-11d91
11d93-11d98 11da0-11da9 11ee0-11ef8 11f00-11f10 11f12-11f3a 11f3e-11f59 11fb0 11fc0-11ff1
11fff-12399 12400-1246e 12470-12474 12480-12543 12f90-12ff2 13000-13455 14400-14646 16800-16a38
16a40-16a5e 16a60-16a69 16a6e-16abe 16ac0-16ac9 16ad0-16aed 16af0-16af5 16b00-16b45 16b50-16b59
16b5b-16b61 16b63-16b77 16b7d-16b8f 16e40-16e9a 16f00-16f4a 16f4f-16f87 16f8f-16f9f 16fe0-16fe4
16ff0-16ff1 17000-187f7 18800-18cd5 18d00-18d08 1aff0-1aff3 1aff5-1affb 1affd-1affe 1b000-1b122
1b132 1b150-1b152 1b155 1b164-1b167 1b170-1b2fb 1bc00-1bc6a 1bc70-1bc7c 1bc80-1bc88 1bc90-1bc99
1bc9c-1bca3 1cf00-1cf2d 1cf30-1cf46 1cf50-1cfc3 1d000-1d0f5 1d100-1d126 1d129-1d1ea 1d200-1d245
1d2c0-1d2d3 1d2e0-1d2f3 1d300-1d356 1d360-1d378 1d400-1d454 1d456-1d49c 1d49e-1d49f 1d4a2
1d4a5-1d4a6 1d4a9-1d4ac 1d4ae-1d4b9 1d4bb 1d4bd-1d4c3 1d4c5-1d505 1d507-1d50a 1d50d-1d514
1d516-1d51c 1d51e-1d539 1d53b-1d53e 1d540-1d544 1d546 1d54a-1d550 1d552-1d6a5 1d6a8-1d7cb
1d7ce-1da8b 1da9b-1da9f 1daa1-1daaf 1df00-1df1e 1df25-1df2a 1e000-1e006 1e008-1e018 1e01b-1e021
1e023-1e024 1e026-1e02a 1e030-1e06d 1e08f 1e100-1e12c 1e130-1e13d 1e140-1e149 1e14e-1e14f
1e290-1e2ae 1e2c0-1e2f9 1e2ff 1e4d0-1e4f9 1e7e0-1e7e6 1e7e8-1e7eb 1e7ed-1e7ee 1e7f0-1e7fe
1e800-1e8c4 1e8c7-1e8d6 1e900-1e94b 1e950-1e959 1e95e-1e95f 1ec71-1ecb4 1ed01-1ed3d 1ee00-1ee03
1ee05-1ee1f 1ee21-1ee22 1ee24 1ee27 1ee29-1ee32 1ee34-1ee37 1ee39 1ee3b 1ee42 1ee47 1ee49 1ee4b
1ee4d-1ee4f 1ee51-1ee52 1ee54 1ee57 1ee59 1ee5b 1ee5d 1ee5f 1ee61-1ee62 1ee64 1ee67-1ee6a
1ee6c-1ee72 1ee74-1ee77 1ee79-1ee7c 1ee7e 1ee80-1ee89 1ee8b-1ee9b 1eea1-1eea3 1eea5-1eea9
1eeab-1eebb 1eef0-1eef1 1f000-1f02b 1f030-1f093 1f0a0-1f0ae 1f0b1-1f0bf 1f0c1-1f0cf 1f0d1-1f0f5
1f100-1f1ad 1f1e6-1f202 1f210-1f23b 1f240-1f248 1f250-1f251 1f260-1f265 1f300-1f6d7 1f6dc-1f6ec
1f6f0-1f6fc 1f700-1f776 1f77b-1f7d9 1f7e0-1f7eb 1f7f0 1f800-1f80b 1f810-1f847 1f850-1f859
1f860-1f887 1f890-1f8ad 1f8b0-1f8b1 1f900-1fa53 1fa60-1fa6d 1fa70-1fa7c 1fa80-1fa88 1fa90-1fabd
1fabf-1fac5 1face-1fadb 1fae0-1fae8 1faf0-1faf8 1fb00-1fb92 1fb94-1fbca 1fbf0-1fbf9 20000-2a6df
2a700-2b739 2b740-2b81d 2b820-2cea1 2ceb0-2ebe0 2f800-2fa1d 30000-3134a 31350-323af e0001
e0020-e007f e0100-e01ef f0000-ffffd 100000-10fffd
""")

_UNICODE_15_SPACE = _unicode_range_pattern("""
20 a0 1680 2000-200a 2028-2029 202f 205f 3000
""")

_UNICODE_15_NUMBER = _unicode_range_pattern("""
30-39 b2-b3 b9 bc-be 660-669 6f0-6f9 7c0-7c9 966-96f 9e6-9ef 9f4-9f9 a66-a6f ae6-aef b66-b6f b72-b77
be6-bf2 c66-c6f c78-c7e ce6-cef d58-d5e d66-d78 de6-def e50-e59 ed0-ed9 f20-f33 1040-1049 1090-1099
1369-137c 16ee-16f0 17e0-17e9 17f0-17f9 1810-1819 1946-194f 19d0-19da 1a80-1a89 1a90-1a99 1b50-1b59
1bb0-1bb9 1c40-1c49 1c50-1c59 2070 2074-2079 2080-2089 2150-2182 2185-2189 2460-249b 24ea-24ff
2776-2793 2cfd 3007 3021-3029 3038-303a 3192-3195 3220-3229 3248-324f 3251-325f 3280-3289 32b1-32bf
a620-a629 a6e6-a6ef a830-a835 a8d0-a8d9 a900-a909 a9d0-a9d9 a9f0-a9f9 aa50-aa59 abf0-abf9 ff10-ff19
10107-10133 10140-10178 1018a-1018b 102e1-102fb 10320-10323 10341 1034a 103d1-103d5 104a0-104a9
10858-1085f 10879-1087f 108a7-108af 108fb-108ff 10916-1091b 109bc-109bd 109c0-109cf 109d2-109ff
10a40-10a48 10a7d-10a7e 10a9d-10a9f 10aeb-10aef 10b58-10b5f 10b78-10b7f 10ba9-10baf 10cfa-10cff
10d30-10d39 10e60-10e7e 10f1d-10f26 10f51-10f54 10fc5-10fcb 11052-1106f 110f0-110f9 11136-1113f
111d0-111d9 111e1-111f4 112f0-112f9 11450-11459 114d0-114d9 11650-11659 116c0-116c9 11730-1173b
118e0-118f2 11950-11959 11c50-11c6c 11d50-11d59 11da0-11da9 11f50-11f59 11fc0-11fd4 12400-1246e
16a60-16a69 16ac0-16ac9 16b50-16b59 16b5b-16b61 16e80-16e96 1d2c0-1d2d3 1d2e0-1d2f3 1d360-1d378
1d7ce-1d7ff 1e140-1e149 1e2f0-1e2f9 1e4f0-1e4f9 1e8c7-1e8cf 1e950-1e959 1ec71-1ecab 1ecad-1ecaf
1ecb1-1ecb4 1ed01-1ed2d 1ed2f-1ed3d 1f100-1f10c 1fbf0-1fbf9
""")

_UNICODE_15_INVISIBLE = _unicode_range_pattern("""
20 a0 ad 34f 600-605 61c 6dd 70f 890-891 8e2 115f-1160 1680 17b4-17b5 180b-180f 2000-200f 2028-202f
205f-2064 2066-206f 3000 3164 e000-f8ff fe00-fe0f feff ffa0 fff9-fffb 110bd 110cd 13430-1343f
1bca0-1bca3 1d173-1d17a e0001 e0020-e007f e0100-e01ef f0000-ffffd 100000-10fffd
""")

_UNICODE_15_PIN_SEPARATOR = _unicode_range_pattern("""
20-2f 3a-40 5b-60 7b-7e a0-a9 ab-b1 b4 b6-b8 bb bf d7 f7 2c2-2c5 2d2-2df 2e5-2eb 2ed 2ef-2ff 34f 375
37e 384-385 387 3f6 482 55a-55f 589-58a 58d-58f 5be 5c0 5c3 5c6 5f3-5f4 600-60f 61b-61f 66a-66d 6d4
6dd-6de 6e9 6fd-6fe 700-70d 70f 7f6-7f9 7fe-7ff 830-83e 85e 888 890-891 8e2 964-965 970 9f2-9f3
9fa-9fb 9fd a76 af0-af1 b70 bf3-bfa c77 c7f c84 d4f d79 df4 e3f e4f e5a-e5b f01-f17 f1a-f1f f34 f36
f38 f3a-f3d f85 fbe-fc5 fc7-fcc fce-fda 104a-104f 109e-109f 10fb 115f-1160 1360-1368 1390-1399 1400
166d-166e 1680 169b-169c 16eb-16ed 1735-1736 17b4-17b5 17d4-17d6 17d8-17db 1800-180f 1940 1944-1945
19de-19ff 1a1e-1a1f 1aa0-1aa6 1aa8-1aad 1b5a-1b6a 1b74-1b7e 1bfc-1bff 1c3b-1c3f 1c7e-1c7f 1cc0-1cc7
1cd3 1fbd 1fbf-1fc1 1fcd-1fcf 1fdd-1fdf 1fed-1fef 1ffd-1ffe 2000-2064 2066-206f 207a-207e 208a-208e
20a0-20c0 2100-2101 2103-2106 2108-2109 2114 2116-2118 211e-2123 2125 2127 2129 212e 213a-213b
2140-2144 214a-214d 214f 218a-218b 2190-2426 2440-244a 249c-24e9 2500-2775 2794-2b73 2b76-2b95
2b97-2bff 2ce5-2cea 2cf9-2cfc 2cfe-2cff 2d70 2e00-2e2e 2e30-2e5d 2e80-2e99 2e9b-2ef3 2f00-2fd5
2ff0-2ffb 3000-3004 3008-3020 3030 3036-3037 303d-303f 309b-309c 30a0 30fb 3164 3190-3191 3196-319f
31c0-31e3 3200-321e 322a-3247 3250 3260-327f 328a-32b0 32c0-33ff 4dc0-4dff a490-a4c6 a4fe-a4ff
a60d-a60f a673 a67e a6f2-a6f7 a700-a716 a720-a721 a789-a78a a828-a82b a836-a839 a874-a877 a8ce-a8cf
a8f8-a8fa a8fc a92e-a92f a95f a9c1-a9cd a9de-a9df aa5c-aa5f aa77-aa79 aade-aadf aaf0-aaf1 ab5b
ab6a-ab6b abeb e000-f8ff fb29 fbb2-fbc2 fd3e-fd4f fdcf fdfc-fe19 fe30-fe52 fe54-fe66 fe68-fe6b feff
ff01-ff0f ff1a-ff20 ff3b-ff40 ff5b-ff65 ffa0 ffe0-ffe6 ffe8-ffee fff9-fffd 10100-10102 10137-1013f
10179-10189 1018c-1018e 10190-1019c 101a0 101d0-101fc 1039f 103d0 1056f 10857 10877-10878 1091f
1093f 10a50-10a58 10a7f 10ac8 10af0-10af6 10b39-10b3f 10b99-10b9c 10ead 10f55-10f59 10f86-10f89
11047-1104d 110bb-110c1 110cd 11140-11143 11174-11175 111c5-111c8 111cd 111db 111dd-111df
11238-1123d 112a9 1144b-1144f 1145a-1145b 1145d 114c6 115c1-115d7 11641-11643 11660-1166c 116b9
1173c-1173f 1183b 11944-11946 119e2 11a3f-11a46 11a9a-11a9c 11a9e-11aa2 11b00-11b09 11c41-11c45
11c70-11c71 11ef7-11ef8 11f43-11f4f 11fd5-11ff1 11fff 12470-12474 12ff1-12ff2 13430-1343f
16a6e-16a6f 16af5 16b37-16b3f 16b44-16b45 16e97-16e9a 16fe2 1bc9c 1bc9f-1bca3 1cf50-1cfc3
1d000-1d0f5 1d100-1d126 1d129-1d164 1d16a-1d16c 1d173-1d17a 1d183-1d184 1d18c-1d1a9 1d1ae-1d1ea
1d200-1d241 1d245 1d300-1d356 1d6c1 1d6db 1d6fb 1d715 1d735 1d74f 1d76f 1d789 1d7a9 1d7c3
1d800-1d9ff 1da37-1da3a 1da6d-1da74 1da76-1da83 1da85-1da8b 1e14f 1e2ff 1e95e-1e95f 1ecac 1ecb0
1ed2e 1eef0-1eef1 1f000-1f02b 1f030-1f093 1f0a0-1f0ae 1f0b1-1f0bf 1f0c1-1f0cf 1f0d1-1f0f5
1f10d-1f1ad 1f1e6-1f202 1f210-1f23b 1f240-1f248 1f250-1f251 1f260-1f265 1f300-1f6d7 1f6dc-1f6ec
1f6f0-1f6fc 1f700-1f776 1f77b-1f7d9 1f7e0-1f7eb 1f7f0 1f800-1f80b 1f810-1f847 1f850-1f859
1f860-1f887 1f890-1f8ad 1f8b0-1f8b1 1f900-1fa53 1fa60-1fa6d 1fa70-1fa7c 1fa80-1fa88 1fa90-1fabd
1fabf-1fac5 1face-1fadb 1fae0-1fae8 1faf0-1faf8 1fb00-1fb92 1fb94-1fbca e0001 e0020-e007f
e0100-e01ef f0000-ffffd 100000-10fffd
""")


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
    return _UNICODE_15_SPACE.fullmatch(ch) is not None


def _strip_unicode_z(text: str) -> str:
    start = 0
    end = len(text)
    while start < end and _is_unicode_space_z(text[start]):
        start += 1
    while end > start and _is_unicode_space_z(text[end - 1]):
        end -= 1
    return text[start:end]


def _check_unicode_repertoire(text: str, name: str) -> None:
    if any(not _UNICODE_15_ASSIGNED.fullmatch(ch) for ch in text):
        raise ValueError(f"{name} contains a code point outside Unicode 15.0")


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
    _check_unicode_repertoire(passphrase, "passphrase")
    stripped = _strip_unicode_z(passphrase)
    if len(stripped) < MIN_PASSPHRASE_LENGTH:
        raise ValueError(
            f"backup passphrase must be at least {MIN_PASSPHRASE_LENGTH} characters; short PIN wrapping is forbidden"
        )
    compact = [ch for ch in stripped if not _UNICODE_15_PIN_SEPARATOR.fullmatch(ch)]
    if compact and all(_UNICODE_15_NUMBER.fullmatch(ch) for ch in compact):
        raise ValueError(
            "numeric-only PINs are forbidden for offline backup wrapping; "
            "use a high-entropy passphrase or ML-KEM recovery key"
        )
    visible = {ch for ch in stripped if not _UNICODE_15_INVISIBLE.fullmatch(ch)}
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
        _check_unicode_repertoire(bip39_passphrase, "bip39_passphrase")
        if any(unicodedata.category(ch) == "Cn" for ch in bip39_passphrase):
            raise ValueError("bip39_passphrase contains a code point unsupported by this runtime")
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
      The predicate must be synchronous.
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
        active = is_active(entry)
        if inspect.isawaitable(active):
            if inspect.iscoroutine(active):
                active.close()
            raise TypeError("is_active must be synchronous")
        if not isinstance(active, bool):
            raise TypeError("is_active must return a boolean")
        if active:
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
