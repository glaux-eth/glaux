// SPDX-License-Identifier: MIT

/**
 * glaux-pq-seed-v1: deterministic post-quantum key generation seeds from a 256-bit steel backup.
 *
 * The root is the raw 32-byte entropy of a 24-word BIP-39 mnemonic or the 32-byte master secret of a 33-word
 * SLIP-0039 backup. Every output is byte-for-byte the output of `scripts/tools/glaux_pq_seed.py`.
 *
 *     ctx(scheme) = "glaux-pq-v1/" || scheme || "/" || uint64be(chain_scope) || uint32be(account_idx)
 *                   || uint32be(rotation_epoch)
 *     output      = HKDF-Expand-SHA256(PRK, ctx(scheme) || label, length)
 *
 * - The root is exactly 32 bytes, a 2^128 search bound under Grover's algorithm. 12-word roots are refused.
 * - `bip39` and `slip39` roots, and the salted and unsalted forms, never share a PRK.
 * - Secret and public parts use disjoint labels, so no secret HKDF block is chained into a public `PK.seed`.
 *
 * Raw BIP-39 entropy does not include the optional passphrase (the 25th word). A user who relies on one must supply
 * it as `bip39Passphrase`, otherwise the steel plate alone derives the reserve keys.
 *
 * Invalid input throws `TypeError` (wrong type) or `RangeError` (wrong value), like the reference. Clearing memory is
 * best effort: a JavaScript engine can keep copies, and strings cannot be cleared.
 */

import { extract } from "@noble/hashes/hkdf";
import { pbkdf2 } from "@noble/hashes/pbkdf2";
import { sha256 } from "@noble/hashes/sha256";
import { sha512 } from "@noble/hashes/sha512";

import { bytesToHex, concatBytes, isBytes, uintToBytes, utf8ToBytes } from "./bytes.js";

/** Domain prefix of every hash and HKDF input of this derivation. */
export const SPEC_VERSION = "glaux-pq-v1";
/** Length of the root entropy: 256 bits. */
export const ROOT_ENTROPY_BYTES = 32;
/** Length of the master PRK. */
export const PRK_BYTES = 32;
/** Minimum length of a nonempty wallet salt: 128 bits. */
export const MIN_WALLET_SALT_BYTES = 16;
/** Length of `SK.seed || SK.prf` of SLH-DSA-SHA2-128s. */
export const SLH_DSA_128S_SK_BYTES = 32;
/** Length of `PK.seed` of SLH-DSA-SHA2-128s. */
export const SLH_DSA_128S_PK_SEED_BYTES = 16;
/** Length of the FIPS 205 key generation seed, `SK.seed || SK.prf || PK.seed`. */
export const SLH_DSA_128S_SEED_BYTES = 48;
/** Length of the FIPS 204 ML-DSA-65 seed, `xi`. */
export const ML_DSA_65_SEED_BYTES = 32;
/** Length of the leanSPHINCS-160 master subseed. */
export const LEANSPHINCS_SEED_BYTES = 32;
/** n of leanSPHINCS-160. */
export const LEANSPHINCS_N_BYTES = 20;
/** Length of the leanSPHINCS-160 key generation seed, `SK.seed || SK.prf || PK.seed`. */
export const LEANSPHINCS_KEYGEN_SEED_BYTES = 60;
/** PBKDF2-HMAC-SHA512 iterations applied to a BIP-39 passphrase. */
export const BIP39_PBKDF2_ITERATIONS = 2048;
/** Account indices probed by default in a recovery scan. */
export const DEFAULT_GAP_LIMIT = 16;
/** Largest accepted gap limit. */
export const MAX_GAP_LIMIT = 64;
/** Account indices an activity scan never goes past. */
export const MAX_SCAN_TOTAL = 1024;
/** Minimum length of a backup passphrase, in Unicode code points. */
export const MIN_PASSPHRASE_LENGTH = 12;
export const UINT32_MAX = 0xffffffff;
export const UINT64_MAX = 0xffffffffffffffffn;

/** Kinds of root entropy, each with its own derivation domain. */
export const VALID_SOURCE_TAGS = Object.freeze(["bip39", "slip39"] as const);

/** `bip39` for raw 24-word entropy, `slip39` for a recovered SLIP-0039 master secret. */
export type PqSeedSourceTag = (typeof VALID_SOURCE_TAGS)[number];

/** Options of `deriveMasterPrk`. Only own properties are read, and the camelCase name wins. */
export interface MasterPrkOptions {
  /** The BIP-39 passphrase (25th word), valid with the `bip39` source only. No passphrase when omitted or empty. */
  readonly bip39Passphrase?: string;
  /** Alias of `bip39Passphrase`, as spelled by the Python reference. */
  readonly bip39_passphrase?: string;
}

/** The three key generation inputs of leanSPHINCS-160, 20 bytes each. `skSeed` and `skPrf` are secret. */
export interface LeansphincsKeygenSeeds {
  readonly skSeed: Uint8Array;
  readonly skPrf: Uint8Array;
  readonly pkSeed: Uint8Array;
}

/** One scanned account. It carries public material only. Names and hex form (no `0x`) are those of the vectors. */
export interface AccountGapEntry {
  /** A `number` when it is a safe integer, else a `bigint`. */
  readonly chain_scope: number | bigint;
  readonly account_idx: number;
  readonly rotation_epoch: number;
  readonly pk_seed_hex: string;
}

/** Synchronous activity predicate of a recovery scan. */
export type AccountGapPredicate = (entry: AccountGapEntry) => boolean;

/** Options of `scanAccountGap`. Only own properties are read, and the camelCase name wins. */
export interface ScanAccountGapOptions {
  readonly rotationEpoch?: number;
  readonly rotation_epoch?: number;
  readonly isActive?: AccountGapPredicate | null;
  readonly is_active?: AccountGapPredicate | null;
}

/** One known-answer case, serialized exactly as `scripts/tools/glaux_pq_seed.py --vectors` does. */
export interface PqSeedVectorCase {
  readonly name: string;
  readonly source_tag: PqSeedSourceTag;
  readonly root_entropy_hex: string;
  readonly wallet_salt_hex: string;
  readonly bip39_passphrase: string;
  readonly chain_scope: number;
  readonly account_idx: number;
  readonly rotation_epoch: number;
  readonly argon2_salt_hex: string;
  readonly master_prk_hex: string;
  readonly slh_dsa_128s_seed_hex: string;
  readonly slh_sk_seed_hex: string;
  readonly slh_sk_prf_hex: string;
  readonly slh_pk_seed_hex: string;
  readonly ml_dsa_65_seed_hex: string;
  readonly leansphincs_seed_hex: string;
  readonly leansphincs_keygen_seed_60b_hex: string;
  readonly leansphincs_sk_seed_20b_hex: string;
  readonly leansphincs_sk_prf_20b_hex: string;
  readonly leansphincs_pk_seed_20b_hex: string;
}

/** The known-answer vectors, computed from fixed public inputs. */
export interface PqSeedVectors {
  readonly spec: string;
  readonly grover_bound_bits: number;
  readonly root_entropy_bytes: number;
  readonly cases: readonly PqSeedVectorCase[];
  readonly gap_scan_default: readonly AccountGapEntry[];
}

// Unicode 15.0 code point ranges (inclusive), shared with the cross-language reference.
// Derived from General_Category and Default_Ignorable_Code_Point. Pinning the assigned
// repertoire keeps NFKD stable. Pinning the policy classes keeps validation independent
// of the runtime Unicode database.
const UNICODE_15_ASSIGNED = unicodeRangePattern(`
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
`);

const UNICODE_15_SPACE = unicodeRangePattern(`
20 a0 1680 2000-200a 2028-2029 202f 205f 3000
`);

const UNICODE_15_NUMBER = unicodeRangePattern(`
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
`);

const UNICODE_15_INVISIBLE = unicodeRangePattern(`
20 a0 ad 34f 600-605 61c 6dd 70f 890-891 8e2 115f-1160 1680 17b4-17b5 180b-180f 2000-200f 2028-202f
205f-2064 2066-206f 3000 3164 e000-f8ff fe00-fe0f feff ffa0 fff9-fffb 110bd 110cd 13430-1343f
1bca0-1bca3 1d173-1d17a e0001 e0020-e007f e0100-e01ef f0000-ffffd 100000-10fffd
`);

const UNICODE_15_PIN_SEPARATOR = unicodeRangePattern(`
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
`);

const SCHEME_SLH_DSA_128S = "slh-dsa-sha2-128s";
const SCHEME_ML_DSA_65 = "ml-dsa-65";
const SCHEME_LEANSPHINCS_160 = "lean-sphincs-160";

// ---------------------------------------------------------------------------------------------------------------
// Input checks.
// ---------------------------------------------------------------------------------------------------------------

function asBytes(value: unknown, name: string): Uint8Array {
  if (!isBytes(value)) {
    throw new TypeError(`${name} must be a Uint8Array`);
  }
  return value;
}

function checkUint32(value: unknown, name: string): number {
  if (typeof value !== "number" || !Number.isInteger(value)) {
    throw new TypeError(`${name} must be an integer`);
  }
  if (value < 0 || value > UINT32_MAX) {
    throw new RangeError(`${name} out of range [0, ${UINT32_MAX}]: ${value}`);
  }
  return value === 0 ? 0 : value; // -0 becomes 0
}

function checkUint64(value: unknown, name: string): bigint {
  let big: bigint;
  if (typeof value === "bigint") {
    big = value;
  } else if (typeof value === "number" && Number.isSafeInteger(value)) {
    big = BigInt(value);
  } else {
    throw new TypeError(`${name} must be a safe integer or a bigint`);
  }
  if (big < 0n || big > UINT64_MAX) {
    throw new RangeError(`${name} out of range [0, 2^64-1]: ${big}`);
  }
  return big;
}

function checkSourceTag(sourceTag: unknown): PqSeedSourceTag {
  if (sourceTag !== "bip39" && sourceTag !== "slip39") {
    throw new RangeError(`source_tag must be one of ${VALID_SOURCE_TAGS.join(", ")}, got ${String(sourceTag)}`);
  }
  return sourceTag;
}

function checkRoot(root32: unknown): Uint8Array {
  const root = asBytes(root32, "root_32");
  if (root.length !== ROOT_ENTROPY_BYTES) {
    throw new RangeError(
      `root_32 must be exactly ${ROOT_ENTROPY_BYTES} bytes (256-bit / 2^128 Grover bound), got ${root.length} bytes`,
    );
  }
  return root;
}

function checkPrk(prk: unknown): Uint8Array {
  const bytes = asBytes(prk, "prk");
  if (bytes.length !== PRK_BYTES) {
    throw new RangeError(`prk must be exactly ${PRK_BYTES} bytes, got ${bytes.length} bytes`);
  }
  return bytes;
}

/** In Unicode mode a valid surrogate pair is one supplementary code point, so only a lone surrogate matches. */
function hasLoneSurrogate(text: string): boolean {
  return /\p{Surrogate}/u.test(text);
}

function unicodeRangePattern(ranges: string): RegExp {
  const classRanges = ranges.trim().split(/\s+/).map((range) => {
    const endpoints = range.split("-").map((hex) => "\\u{" + hex + "}");
    return endpoints.join("-");
  });
  return new RegExp("[" + classRanges.join("") + "]", "u");
}

function checkUnicodeRepertoire(characters: readonly string[], name: string): void {
  if (characters.some((char) => !UNICODE_15_ASSIGNED.test(char))) {
    throw new RangeError(name + " contains a code point outside Unicode 15.0");
  }
}

/** The own property `camel`, else the own property `snake`, else `fallback`. Inherited properties are ignored. */
function ownOption(options: object, camel: string, snake: string, fallback: unknown): unknown {
  const record = options as Readonly<Record<string, unknown>>;
  if (Object.hasOwn(options, camel)) {
    return record[camel];
  }
  return Object.hasOwn(options, snake) ? record[snake] : fallback;
}

function asPromiseLike(value: unknown): PromiseLike<unknown> | undefined {
  if (value !== null && (typeof value === "object" || typeof value === "function")) {
    const { then } = value as { readonly then?: PromiseLike<unknown>["then"] };
    if (typeof then === "function") return { then: then.bind(value) };
  }
  return undefined;
}

// ---------------------------------------------------------------------------------------------------------------
// Hashing and memory.
// ---------------------------------------------------------------------------------------------------------------

/** SHA-256 of the joined parts. They are absorbed one by one, so no joined copy of a secret is left behind. */
function sha256Parts(...parts: readonly Uint8Array[]): Uint8Array {
  const state = sha256.create();
  for (const part of parts) {
    state.update(part);
  }
  return state.digest();
}

function uint32be(value: number): Uint8Array {
  return uintToBytes(value, 4);
}

/** Hex text without `0x`, the form of the known-answer vectors. */
function plainHex(bytes: Uint8Array): string {
  return bytesToHex(bytes).slice(2);
}

/** RFC 5869 HKDF-Extract with HMAC-SHA-256. An empty salt stands for 32 zero bytes. */
export function hkdfExtract(salt: Uint8Array, ikm: Uint8Array): Uint8Array {
  const saltBytes = asBytes(salt, "salt");
  const ikmBytes = asBytes(ikm, "ikm");
  return extract(sha256, ikmBytes, saltBytes.length === 0 ? new Uint8Array(PRK_BYTES) : saltBytes);
}

/**
 * RFC 5869 HKDF-Expand with HMAC-SHA-256, for 1 to 8,160 bytes.
 *
 * The loop is written out because the library's `expand` returns a slice and leaves its own copy of the output in
 * memory. HKDF-Extract is HMAC with the salt as its key, so `hkdfExtract(prk, message)` is `HMAC(prk, message)`.
 */
export function hkdfExpand(prk: Uint8Array, info: Uint8Array, length: number): Uint8Array {
  const prkBytes = checkPrk(prk);
  const infoBytes = asBytes(info, "info");
  if (typeof length !== "number" || !Number.isInteger(length)) {
    throw new TypeError("length must be an integer");
  }
  if (length <= 0 || length > 255 * PRK_BYTES) {
    throw new RangeError(`length must be in 1..${255 * PRK_BYTES}, got ${length}`);
  }

  const out = new Uint8Array(length);
  // T(i - 1) || info || uint8(i). T(0) is empty, so the first block skips the leading 32 bytes.
  const message = new Uint8Array(PRK_BYTES + infoBytes.length + 1);
  message.set(infoBytes, PRK_BYTES);
  try {
    for (let counter = 1, offset = 0; offset < length; counter++, offset += PRK_BYTES) {
      message[message.length - 1] = counter;
      const block = hkdfExtract(prkBytes, counter === 1 ? message.subarray(PRK_BYTES) : message);
      out.set(block.subarray(0, length - offset), offset);
      message.set(block);
      zeroize(block);
    }
  } finally {
    zeroize(message);
  }
  return out;
}

/** Overwrite `buf` with zeros in place. */
export function zeroize(buf: Uint8Array): void {
  if (!isBytes(buf)) {
    throw new TypeError("zeroize requires a Uint8Array");
  }
  buf.fill(0);
}

/**
 * Run `fn` on `buf`, then clear `buf`, also when `fn` throws.
 *
 * When `fn` returns a promise, `buf` is cleared once that promise settles, and the returned promise settles after
 * that. An asynchronous `fn` therefore never reads a buffer that was already cleared.
 */
export function ephemeralBuffer<T>(
  buf: Uint8Array, fn: (buf: Uint8Array) => T,
): T extends PromiseLike<unknown> ? Promise<Awaited<T>> : T;
export function ephemeralBuffer(buf: Uint8Array, fn: (buf: Uint8Array) => unknown): unknown {
  if (!isBytes(buf)) {
    throw new TypeError("ephemeralBuffer requires a Uint8Array");
  }
  if (typeof fn !== "function") {
    throw new TypeError("ephemeralBuffer callback must be a function");
  }
  let pending = false;
  try {
    const result = fn(buf);
    const promise = asPromiseLike(result);
    if (promise) {
      const settled = Promise.resolve(promise).finally(() => zeroize(buf));
      pending = true;
      return settled;
    }
    return result;
  } finally {
    if (!pending) {
      zeroize(buf);
    }
  }
}

// ---------------------------------------------------------------------------------------------------------------
// Backup passphrase policy.
// ---------------------------------------------------------------------------------------------------------------

function isForbiddenControlOrBom(char: string): boolean {
  const code = char.codePointAt(0) as number;
  return code <= 0x1f || (code >= 0x7f && code <= 0x9f) || code === 0xfeff;
}

/**
 * Throw unless `passphrase` is acceptable for wrapping an offline backup.
 *
 * The Unicode 15.0 policy rejects lone surrogates, control characters, the BOM and unassigned code points.
 * It requires 12 code points after trimming separators and at least 6 distinct visible characters. It also
 * rejects numeric-only PINs with intervening separators. This policy is a floor and does not measure entropy.
 */
export function validateBackupPassphrase(passphrase: string): void {
  if (typeof passphrase !== "string") {
    throw new TypeError("passphrase must be a string");
  }
  if (hasLoneSurrogate(passphrase)) {
    throw new RangeError("passphrase contains invalid lone Unicode surrogate");
  }
  const characters = Array.from(passphrase);
  if (characters.some(isForbiddenControlOrBom)) {
    throw new RangeError("passphrase contains forbidden control or BOM character");
  }
  checkUnicodeRepertoire(characters, "passphrase");
  let start = 0;
  let end = characters.length;
  while (start < end && UNICODE_15_SPACE.test(characters[start] as string)) {
    start++;
  }
  while (end > start && UNICODE_15_SPACE.test(characters[end - 1] as string)) {
    end--;
  }
  const codePoints = characters.slice(start, end);
  if (codePoints.length < MIN_PASSPHRASE_LENGTH) {
    throw new RangeError(
      `backup passphrase must be at least ${MIN_PASSPHRASE_LENGTH} characters; short PIN wrapping is forbidden`,
    );
  }
  const compact = codePoints.filter((char) => !UNICODE_15_PIN_SEPARATOR.test(char));
  if (compact.length > 0 && compact.every((char) => UNICODE_15_NUMBER.test(char))) {
    throw new RangeError(
      "numeric-only PINs are forbidden for offline backup wrapping; " +
        "use a high-entropy passphrase or ML-KEM recovery key",
    );
  }
  const visible = codePoints.filter((char) => !UNICODE_15_INVISIBLE.test(char));
  if (new Set(visible).size < 6) {
    throw new RangeError("backup passphrase has insufficient character diversity; use a high-entropy passphrase");
  }
}

/**
 * The KDF input of a new passphrase: the UTF-8 bytes of its NFKD form, as BIP-39 normalizes its passphrase.
 *
 * The NFC and NFD spellings of one text give the same bytes on every platform. The text must lie in the Unicode 15.0
 * repertoire, which keeps its NFKD form the same in every runtime: a lone surrogate, a code point outside that
 * repertoire and one this runtime does not know throw `RangeError`. The caller owns and clears the bytes.
 */
export function passphraseKdfInput(passphrase: string, name = "passphrase"): Uint8Array {
  if (typeof passphrase !== "string") {
    throw new TypeError(`${name} must be a string`);
  }
  if (hasLoneSurrogate(passphrase)) {
    throw new RangeError(`${name} contains invalid lone Unicode surrogate`);
  }
  const characters = Array.from(passphrase);
  checkUnicodeRepertoire(characters, name);
  if (characters.some((char) => !/\p{Assigned}/u.test(char))) {
    throw new RangeError(`${name} contains a code point unsupported by this runtime`);
  }
  return utf8ToBytes(passphrase.normalize("NFKD"));
}

/**
 * The KDF inputs to try for the passphrase of an existing backup, in order and without duplicates.
 *
 * The first is the UTF-8 of the NFKD form, which `passphraseKdfInput` gives to a new backup. A backup written before
 * passphrases were normalized holds the UTF-8 of the text as it was typed: that text is tried next, then its NFC form,
 * the one most platforms type. No policy applies to an existing backup, so nothing is refused, and a lone surrogate
 * becomes U+FFFD as `TextEncoder` encoded it. The caller owns and clears the bytes.
 */
export function passphraseKdfInputsToOpen(passphrase: string): Uint8Array[] {
  if (typeof passphrase !== "string") {
    throw new TypeError("passphrase must be a string");
  }
  // In Unicode mode a valid surrogate pair is one code point, so only a lone surrogate is replaced.
  const text = passphrase.replace(/\p{Surrogate}/gu, "\ufffd");
  const forms = new Set([text.normalize("NFKD"), text, text.normalize("NFC")]);
  return Array.from(forms, (form) => utf8ToBytes(form));
}

// ---------------------------------------------------------------------------------------------------------------
// Master PRK.
// ---------------------------------------------------------------------------------------------------------------

/**
 * The 32-byte salt of an external Argon2id stretching, unique to the root:
 * `SHA-256("glaux-pq-v1:argon2:" || source_tag || root_32)`.
 */
export function deriveArgon2Salt(root32: Uint8Array, sourceTag: PqSeedSourceTag): Uint8Array {
  const root = checkRoot(root32);
  const tag = checkSourceTag(sourceTag);
  return sha256Parts(utf8ToBytes(`${SPEC_VERSION}:argon2:${tag}`), root);
}

/**
 * The 32-byte master PRK of a 256-bit root, `HKDF-Extract-SHA256(salt, root_32)`. The caller owns and clears it.
 *
 * The extract salt is one of:
 *
 * - no wallet salt, no passphrase: `"glaux-pq-v1:nopw:" || source_tag`;
 * - wallet salt only: `SHA-256("glaux-pq-v1:pw:" || source_tag || ":" || root_32 || uint32be(len) || wallet_salt)`;
 * - BIP-39 passphrase, with or without a wallet salt:
 *   `SHA-256("glaux-pq-v1:bip39-pw:" || root_32 || uint32be(32) || pw_dk || uint32be(len) || wallet_salt)`, where
 *   `pw_dk = PBKDF2-HMAC-SHA512(NFKD(passphrase), SHA-256("glaux-pq-v1:bip39-pw-salt:" || root_32), 2048, 32)`.
 *
 * `walletSalt` is empty or at least 16 bytes. SLIP-0039 binds its passphrase inside the recovered master secret, so a
 * passphrase with the `slip39` source is refused.
 */
export function deriveMasterPrk(
  root32: Uint8Array,
  sourceTag: PqSeedSourceTag,
  walletSalt: Uint8Array = new Uint8Array(0),
  options: MasterPrkOptions = {},
): Uint8Array {
  const root = checkRoot(root32);
  const tag = checkSourceTag(sourceTag);
  const salt = asBytes(walletSalt, "wallet_salt");

  if (options === null || typeof options !== "object" || Array.isArray(options)) {
    throw new TypeError("options must be an object");
  }
  const passphrase = ownOption(options, "bip39Passphrase", "bip39_passphrase", "");
  if (typeof passphrase !== "string") {
    throw new TypeError("bip39_passphrase must be a string");
  }
  if (hasLoneSurrogate(passphrase)) {
    throw new RangeError("bip39_passphrase contains invalid lone Unicode surrogate");
  }
  if (passphrase.length > 0 && tag !== "bip39") {
    throw new RangeError(
      "bip39_passphrase is only valid with source_tag='bip39'; " +
        "SLIP-0039 binds its passphrase inside the recovered master secret",
    );
  }
  if (salt.length > 0 && salt.length < MIN_WALLET_SALT_BYTES) {
    throw new RangeError(
      `wallet_salt must be empty or at least ${MIN_WALLET_SALT_BYTES} bytes (128 bits), got ${salt.length} bytes`,
    );
  }

  if (passphrase.length === 0 && salt.length === 0) {
    return hkdfExtract(utf8ToBytes(`${SPEC_VERSION}:nopw:${tag}`), root);
  }

  let extractSalt: Uint8Array;
  if (passphrase.length > 0) {
    const normalized = passphraseKdfInput(passphrase, "bip39_passphrase");
    const stretchSalt = sha256Parts(utf8ToBytes(`${SPEC_VERSION}:bip39-pw-salt:`), root);
    const stretched = pbkdf2(sha512, normalized, stretchSalt, { c: BIP39_PBKDF2_ITERATIONS, dkLen: PRK_BYTES });
    extractSalt = sha256Parts(
      utf8ToBytes(`${SPEC_VERSION}:bip39-pw:`),
      root,
      uint32be(stretched.length),
      stretched,
      uint32be(salt.length),
      salt,
    );
    zeroize(normalized);
    zeroize(stretchSalt);
    zeroize(stretched);
  } else {
    extractSalt = sha256Parts(utf8ToBytes(`${SPEC_VERSION}:pw:${tag}:`), root, uint32be(salt.length), salt);
  }
  try {
    return hkdfExtract(extractSalt, root);
  } finally {
    zeroize(extractSalt);
  }
}

// ---------------------------------------------------------------------------------------------------------------
// Child seeds.
// ---------------------------------------------------------------------------------------------------------------

/** `ctx(scheme)`, the fixed-length framing of one account of one scheme. */
function buildContext(scheme: string, chainScope: unknown, accountIdx: unknown, rotationEpoch: unknown): Uint8Array {
  const scope = checkUint64(chainScope, "chain_scope");
  const account = checkUint32(accountIdx, "account_idx");
  const epoch = checkUint32(rotationEpoch, "rotation_epoch");
  return concatBytes(
    utf8ToBytes(`${SPEC_VERSION}/${scheme}/`),
    uintToBytes(scope, 8),
    uint32be(account),
    uint32be(epoch),
  );
}

function expandLabel(prk: Uint8Array, context: Uint8Array, label: string, length: number): Uint8Array {
  return hkdfExpand(prk, concatBytes(context, utf8ToBytes(label)), length);
}

/** Join secret parts into a new array and clear them. */
function joinAndClear(...parts: readonly Uint8Array[]): Uint8Array {
  const joined = concatBytes(...parts);
  parts.forEach(zeroize);
  return joined;
}

/**
 * The public 16-byte `PK.seed` of an SLH-DSA-SHA2-128s account (label `/pk`).
 *
 * `chainScope` is 0 for multichain reserve keys or an EVM chain ID, as a safe integer or a `bigint` below 2^64.
 */
export function deriveSlhDsa128sPkSeed(
  prk: Uint8Array, chainScope: number | bigint, accountIdx: number, rotationEpoch = 0,
): Uint8Array {
  const context = buildContext(SCHEME_SLH_DSA_128S, chainScope, accountIdx, rotationEpoch);
  return expandLabel(prk, context, "/pk", SLH_DSA_128S_PK_SEED_BYTES);
}

/**
 * The 48-byte FIPS 205 seed `SK.seed || SK.prf || PK.seed` of an SLH-DSA-SHA2-128s account, as `slhKeygen` takes it.
 *
 * The secret half (label `/sk`) and `PK.seed` (label `/pk`) are separate HKDF outputs.
 */
export function deriveSlhDsa128sSeed(
  prk: Uint8Array, chainScope: number | bigint, accountIdx: number, rotationEpoch = 0,
): Uint8Array {
  const context = buildContext(SCHEME_SLH_DSA_128S, chainScope, accountIdx, rotationEpoch);
  return joinAndClear(
    expandLabel(prk, context, "/sk", SLH_DSA_128S_SK_BYTES),
    expandLabel(prk, context, "/pk", SLH_DSA_128S_PK_SEED_BYTES),
  );
}

/** The 32-byte FIPS 204 seed `xi` of an ML-DSA-65 account. */
export function deriveMlDsa65Seed(
  prk: Uint8Array, chainScope: number | bigint, accountIdx: number, rotationEpoch = 0,
): Uint8Array {
  const context = buildContext(SCHEME_ML_DSA_65, chainScope, accountIdx, rotationEpoch);
  return expandLabel(prk, context, "/sk", ML_DSA_65_SEED_BYTES);
}

/** The 32-byte leanSPHINCS-160 master subseed. New code should use `deriveLeansphincs60bSeed`. */
export function deriveLeansphincsSeed(
  prk: Uint8Array, chainScope: number | bigint, accountIdx: number, rotationEpoch = 0,
): Uint8Array {
  const context = buildContext(SCHEME_LEANSPHINCS_160, chainScope, accountIdx, rotationEpoch);
  return expandLabel(prk, context, "/sk", LEANSPHINCS_SEED_BYTES);
}

/** The public 20-byte `PK.seed` of a leanSPHINCS-160 account (label `/pk`). */
export function deriveLeansphincsPkSeed(
  prk: Uint8Array, chainScope: number | bigint, accountIdx: number, rotationEpoch = 0,
): Uint8Array {
  const context = buildContext(SCHEME_LEANSPHINCS_160, chainScope, accountIdx, rotationEpoch);
  return expandLabel(prk, context, "/pk", LEANSPHINCS_N_BYTES);
}

/** The three 20-byte leanSPHINCS-160 inputs, under the disjoint labels `/sk-seed`, `/sk-prf` and `/pk`. */
export function deriveLeansphincsKeygenSeeds(
  prk: Uint8Array, chainScope: number | bigint, accountIdx: number, rotationEpoch = 0,
): LeansphincsKeygenSeeds {
  const context = buildContext(SCHEME_LEANSPHINCS_160, chainScope, accountIdx, rotationEpoch);
  return {
    skSeed: expandLabel(prk, context, "/sk-seed", LEANSPHINCS_N_BYTES),
    skPrf: expandLabel(prk, context, "/sk-prf", LEANSPHINCS_N_BYTES),
    pkSeed: expandLabel(prk, context, "/pk", LEANSPHINCS_N_BYTES),
  };
}

/** The 60-byte leanSPHINCS-160 seed `SK.seed || SK.prf || PK.seed`. */
export function deriveLeansphincs60bSeed(
  prk: Uint8Array, chainScope: number | bigint, accountIdx: number, rotationEpoch = 0,
): Uint8Array {
  const { skSeed, skPrf, pkSeed } = deriveLeansphincsKeygenSeeds(prk, chainScope, accountIdx, rotationEpoch);
  return joinAndClear(skSeed, skPrf, pkSeed);
}

// ---------------------------------------------------------------------------------------------------------------
// Recovery scan.
// ---------------------------------------------------------------------------------------------------------------

/**
 * Scan hardened SLH-DSA-SHA2-128s account indices from 0. Entries carry the public `PK.seed` only.
 *
 * Without `isActive` it returns the window `0 .. gapLimit - 1`. With `isActive` it returns the active entries, and
 * stops after `gapLimit` consecutive inactive indices or at index 1,024. `gapLimit` is 1 to 64.
 *
 * `isActive` is synchronous. A returned promise is refused with `TypeError`, since it would read as active. For a
 * network lookup, take the window first and query its entries.
 *
 * The fourth argument is the rotation epoch or an options object, which then replaces the fifth argument.
 */
export function scanAccountGap(
  prk: Uint8Array,
  chainScope: number | bigint,
  gapLimit: number = DEFAULT_GAP_LIMIT,
  rotationEpoch: number | ScanAccountGapOptions = 0,
  isActive: AccountGapPredicate | null = null,
): AccountGapEntry[] {
  let epochArg: unknown = rotationEpoch;
  let activeArg: unknown = isActive;
  if (rotationEpoch !== null && typeof rotationEpoch === "object" && !Array.isArray(rotationEpoch)) {
    epochArg = ownOption(rotationEpoch, "rotationEpoch", "rotation_epoch", 0) ?? 0;
    activeArg = ownOption(rotationEpoch, "isActive", "is_active", null) ?? null;
  }

  const prkBytes = checkPrk(prk);
  const scope = checkUint64(chainScope, "chain_scope");
  const epoch = checkUint32(epochArg, "rotation_epoch");
  const limit = checkUint32(gapLimit, "gap_limit");
  if (limit === 0 || limit > MAX_GAP_LIMIT) {
    throw new RangeError(`gap_limit must be in 1..${MAX_GAP_LIMIT}, got ${gapLimit}`);
  }
  if (activeArg !== null && typeof activeArg !== "function") {
    throw new TypeError("is_active must be a function or null");
  }

  const scopeValue = scope <= BigInt(Number.MAX_SAFE_INTEGER) ? Number(scope) : scope;
  const entryAt = (accountIdx: number): AccountGapEntry => ({
    chain_scope: scopeValue,
    account_idx: accountIdx,
    rotation_epoch: epoch,
    pk_seed_hex: plainHex(deriveSlhDsa128sPkSeed(prkBytes, scope, accountIdx, epoch)),
  });

  if (activeArg === null) {
    return Array.from({ length: limit }, (_, accountIdx) => entryAt(accountIdx));
  }

  const found: AccountGapEntry[] = [];
  for (let accountIdx = 0, inactive = 0; inactive < limit && accountIdx < MAX_SCAN_TOTAL; accountIdx++) {
    const entry = entryAt(accountIdx);
    const active: unknown = activeArg(entry);
    const promise = asPromiseLike(active);
    if (promise) {
      // A rejected promise must not escape after the caller handles the synchronous error.
      void Promise.resolve(promise).catch(() => undefined);
      throw new TypeError("is_active must be synchronous");
    }
    if (typeof active !== "boolean") {
      throw new TypeError("is_active must return a boolean");
    }
    if (active) {
      found.push(entry);
      inactive = 0;
    } else {
      inactive++;
    }
  }
  return found;
}

// ---------------------------------------------------------------------------------------------------------------
// Known-answer vectors.
// ---------------------------------------------------------------------------------------------------------------

/**
 * The known-answer vectors of the derivation, from fixed public inputs that must never hold funds.
 *
 * `JSON.stringify(buildVectors(), null, 2)` is the output of `scripts/tools/glaux_pq_seed.py --vectors`.
 */
export function buildVectors(): PqSeedVectors {
  const root = Uint8Array.from({ length: ROOT_ENTROPY_BYTES }, (_, index) => index);
  const walletSalt = Uint8Array.from({ length: MIN_WALLET_SALT_BYTES }, (_, index) => 0xa0 + index);
  const noSalt = new Uint8Array(0);

  const inputs: readonly (readonly [
    name: string, tag: PqSeedSourceTag, salt: Uint8Array, passphrase: string,
    scope: number, account: number, epoch: number,
  ])[] = [
    ["bip39_nopw_global_0_0", "bip39", noSalt, "", 0, 0, 0],
    ["slip39_nopw_global_0_0", "slip39", noSalt, "", 0, 0, 0],
    ["bip39_salted_global_0_0", "bip39", walletSalt, "", 0, 0, 0],
    ["slip39_salted_mainnet_1_2", "slip39", walletSalt, "", 1, 1, 2],
    ["bip39_nopw_sepolia_15_0", "bip39", noSalt, "", 11155111, 15, 0],
    ["bip39_passphrase_global_0_0", "bip39", noSalt, "correct-horse-battery-staple-92!", 0, 0, 0],
  ];

  const cases = inputs.map(([name, tag, salt, passphrase, scope, account, epoch]): PqSeedVectorCase => {
    const prk = deriveMasterPrk(root, tag, salt, { bip39Passphrase: passphrase });
    const slh = deriveSlhDsa128sSeed(prk, scope, account, epoch);
    const lean = deriveLeansphincs60bSeed(prk, scope, account, epoch);
    // The property order is part of the serialized form.
    return {
      name,
      source_tag: tag,
      root_entropy_hex: plainHex(root),
      wallet_salt_hex: plainHex(salt),
      bip39_passphrase: passphrase,
      chain_scope: scope,
      account_idx: account,
      rotation_epoch: epoch,
      argon2_salt_hex: plainHex(deriveArgon2Salt(root, tag)),
      master_prk_hex: plainHex(prk),
      slh_dsa_128s_seed_hex: plainHex(slh),
      slh_sk_seed_hex: plainHex(slh.subarray(0, 16)),
      slh_sk_prf_hex: plainHex(slh.subarray(16, 32)),
      slh_pk_seed_hex: plainHex(slh.subarray(32, 48)),
      ml_dsa_65_seed_hex: plainHex(deriveMlDsa65Seed(prk, scope, account, epoch)),
      leansphincs_seed_hex: plainHex(deriveLeansphincsSeed(prk, scope, account, epoch)),
      leansphincs_keygen_seed_60b_hex: plainHex(lean),
      leansphincs_sk_seed_20b_hex: plainHex(lean.subarray(0, 20)),
      leansphincs_sk_prf_20b_hex: plainHex(lean.subarray(20, 40)),
      leansphincs_pk_seed_20b_hex: plainHex(lean.subarray(40, 60)),
    };
  });

  return {
    spec: SPEC_VERSION,
    grover_bound_bits: 128,
    root_entropy_bytes: ROOT_ENTROPY_BYTES,
    cases,
    gap_scan_default: scanAccountGap(deriveMasterPrk(root, "bip39"), 0),
  };
}
