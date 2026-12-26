// SPDX-License-Identifier: MIT

/**
 * Unit and cross-language parity tests for `sdk/src/pqSeed.ts` (glaux-pq-seed-v1).
 *
 * The parity tests run `scripts/tools/glaux_pq_seed.py`, which needs the Python standard library only. Pinned bytes
 * are written in groups of 4 bytes.
 */

import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { existsSync, readFileSync } from "node:fs";
import path from "node:path";
import { describe, it } from "node:test";

import * as sdk from "../src/index.js";
import {
  type AccountGapEntry,
  type PqSeedSourceTag,
  DEFAULT_GAP_LIMIT,
  LEANSPHINCS_KEYGEN_SEED_BYTES,
  MAX_GAP_LIMIT,
  MAX_SCAN_TOTAL,
  UINT32_MAX,
  UINT64_MAX,
  VALID_SOURCE_TAGS,
  buildVectors,
  bytesToHex,
  concatBytes,
  deriveArgon2Salt,
  deriveLeansphincs60bSeed,
  deriveLeansphincsKeygenSeeds,
  deriveLeansphincsPkSeed,
  deriveLeansphincsSeed,
  deriveMasterPrk,
  deriveMlDsa65Seed,
  deriveSlhDsa128sPkSeed,
  deriveSlhDsa128sSeed,
  ephemeralBuffer,
  hexToBytes,
  hkdfExpand,
  hkdfExtract,
  scanAccountGap,
  slhKeygen,
  uintToBytes,
  utf8ToBytes,
  validateBackupPassphrase,
  zeroize,
} from "../src/index.js";
import * as pqSeed from "../src/pqSeed.js";

const HERE: string = import.meta.dirname ?? path.join(process.cwd(), "test");
const REPO_ROOT = path.resolve(HERE, "..", "..");
const REFERENCE = path.join(REPO_ROOT, "scripts", "tools", "glaux_pq_seed.py");

const range = (start: number, end: number) => Uint8Array.from({ length: end - start }, (_, index) => start + index);
const hex = (bytes: Uint8Array) => bytesToHex(bytes).slice(2);
const spaced = (text: string) => text.replace(/\s+/g, "");
const isZero = (bytes: Uint8Array) => bytes.every((byte) => byte === 0);

const ROOT = range(0, 32);
const SALT = range(0xa0, 0xb0);
const NO_SALT = new Uint8Array(0);

/** `ctx(scheme) || label`, built here independently of the module. */
function info(scheme: string, scope: bigint, account: number, epoch: number, label: string): Uint8Array {
  return concatBytes(
    utf8ToBytes(`glaux-pq-v1/${scheme}/`), uintToBytes(scope, 8), uintToBytes(account, 4), uintToBytes(epoch, 4),
    utf8ToBytes(label),
  );
}

function runPython(args: readonly string[], input?: unknown): string {
  const fromEnv = process.env.GLAUX_PYTHON;
  const venv = path.join(REPO_ROOT, ".venv", "bin", "python");
  const python = fromEnv && existsSync(fromEnv) ? path.resolve(fromEnv) : existsSync(venv) ? venv : "python3";
  const result = spawnSync(python, [...args], {
    cwd: REPO_ROOT,
    encoding: "utf8",
    env: { ...process.env, PYTHONDONTWRITEBYTECODE: "1" },
    ...(input === undefined ? {} : { input: JSON.stringify(input) }),
  });
  assert.equal(result.status, 0, result.error?.message ?? result.stderr);
  return result.stdout;
}

const STRONG = "correct-horse-battery-staple-92!";
const TWELVE_EMOJI =
  "\u{1f510}\u{1f511}\u{1f389}\u{1f680}\u{1f48e}\u{1f525}\u{1f30d}\u{1f31f}\u{1f3af}\u{1f9e9}\u{1f6e1}\u{1f3f0}";

const REJECTED_PASSPHRASES: readonly string[] = [
  "",
  "1234",
  "048291",
  "12345678",
  "123456789012",
  "1234 5678 90",
  "1234-5678-90",
  "1234.5678.9012",
  "1234_5678_9012",
  "1234,5678,9012",
  "1234+5678+9012",
  "(123)456#7890",
  "------------",
  // Fullwidth digits.
  "\uff11\uff12\uff13\uff14\uff15\uff16\uff17\uff18\uff19\uff10\uff11\uff12",
  // 6 code points in 12 UTF-16 units.
  "\u{1f510}\u{1f511}\u{1f389}\u{1f680}\u{1f48e}\u{1f525}",
  "abcde       a",
  "short!99",
  "aaaaaaaaaaaa",
  "valid-prefix-\ud800-lone",
  "valid-prefix-\udc00-lone",
  "1234567890\ufeff1",
  "\ufeffcorrect-horse-battery-staple-92!",
  "abcdefghijk\x1f",
  "abcdefghijkl\x00",
  "abcdefghijkl\x7f",
  "abcdefghijkl\x85",
  // Format characters are neither visible nor a way to hide digits.
  "\u200b\u200c\u200d\u2060\u2061\u2062\u2063\u2064\u00ad\u061c\u180e\u200e",
  "1234\u200b5678\u200c9012",
  // 11 code points once the surrounding spaces are trimmed.
  "  abcdefghijk\u3000",
];

const ACCEPTED_PASSPHRASES: readonly string[] = [
  STRONG,
  `  ${STRONG}  `,
  `\u00a0${STRONG}\u3000`,
  TWELVE_EMOJI,
  "abcdefghijkl",
];

describe("RFC 5869 HKDF-SHA-256", () => {
  const cases = [
    {
      name: "A.1", ikm: new Uint8Array(22).fill(0x0b), salt: range(0x00, 0x0d), info: range(0xf0, 0xfa), length: 42,
      prk: "07770936 2c2e32df 0ddc3f0d c47bba63 90b6c73b b50f9c31 22ec844a d7c2b3e5",
      okm: "3cb25f25 faacd57a 90434f64 d0362f2a 2d2d0a90 cf1a5a4c 5db02d56 ecc4c5bf 34007208 d5b88718 5865",
    },
    {
      name: "A.2", ikm: range(0x00, 0x50), salt: range(0x60, 0xb0), info: range(0xb0, 0x100), length: 82,
      prk: "06a6b88c 5853361a 06104c9c eb35b45c ef760014 90467101 4a193f40 c15fc244",
      okm:
        "b11e398d c80327a1 c8e7f78c 596a4934 4f012eda 2d4efad8 a050cc4c 19afa97c 59045a99 cac78272 71cb41c6 " +
        "5e590e09 da327560 0c2f09b8 367793a9 aca3db71 cc30c581 79ec3e87 c14c01d5 c1f3434f 1d87",
    },
    {
      name: "A.3", ikm: new Uint8Array(22).fill(0x0b), salt: NO_SALT, info: NO_SALT, length: 42,
      prk: "19ef24a3 2c717b16 7f33a91d 6f648bdf 96596776 afdb6377 ac434c1c 293ccb04",
      okm: "8da4e775 a563c18f 715f802a 063c5a31 b8a11f5c 5ee1879e c3454e5f 3c738d2d 9d201395 faa4b61a 96c8",
    },
  ];
  for (const vector of cases) {
    it(`reproduces test case ${vector.name}`, () => {
      const prk = hkdfExtract(vector.salt, vector.ikm);
      assert.equal(hex(prk), spaced(vector.prk));
      assert.equal(hex(hkdfExpand(prk, vector.info, vector.length)), spaced(vector.okm));
    });
  }

  it("bounds the output length and gives prefixes of one stream", () => {
    const prk = deriveMasterPrk(ROOT, "bip39");
    const longest = hkdfExpand(prk, SALT, 255 * 32);
    assert.equal(longest.length, 255 * 32);
    for (const length of [1, 20, 31, 32, 33, 64, 65]) {
      assert.equal(hex(hkdfExpand(prk, SALT, length)), hex(longest.subarray(0, length)), String(length));
    }
    for (const length of [0, -1, 255 * 32 + 1]) {
      assert.throws(() => hkdfExpand(prk, SALT, length), RangeError);
    }
    for (const length of [1.5, Number.NaN, "32", true, 32n]) {
      assert.throws(() => hkdfExpand(prk, SALT, length as never), TypeError);
    }
    assert.throws(() => hkdfExpand(new Uint8Array(31), SALT, 32), RangeError);
    assert.throws(() => hkdfExpand(prk, "info" as never, 32), TypeError);
    assert.throws(() => hkdfExtract("salt" as never, ROOT), TypeError);
    assert.throws(() => hkdfExtract(SALT, [1, 2] as never), TypeError);
  });

  it("does not change its inputs", () => {
    const prk = deriveMasterPrk(ROOT, "bip39", SALT, { bip39Passphrase: STRONG });
    const before = hex(prk);
    deriveSlhDsa128sSeed(prk, 0, 0);
    deriveLeansphincs60bSeed(prk, 0, 0);
    assert.equal(hex(prk), before);
    assert.equal(hex(ROOT), hex(range(0, 32)));
    assert.equal(hex(SALT), hex(range(0xa0, 0xb0)));
  });
});

describe("known-answer vectors", () => {
  it("reproduces the pinned bip39 and slip39 outputs", () => {
    const bip39 = deriveMasterPrk(ROOT, "bip39");
    assert.equal(hex(bip39), spaced("1fe37fe3 2bf8a3a2 49f21775 bb2bec2c 5aa07edf 49a0bcf1 235bfd8f f54b5cc4"));
    assert.equal(
      hex(deriveSlhDsa128sSeed(bip39, 0, 0, 0)),
      spaced(
        "7d1bc479 579d6a84 ab7e363a 461f0c9a 4c27e378 598e68b6 06959125 c82de99e 58b7912f 798caac4 3252240a 1297425f",
      ),
    );
    assert.equal(
      hex(deriveMlDsa65Seed(bip39, 0, 0, 0)),
      spaced("91c75639 9673555c 389680e4 4879a170 0291841b 893f53d7 fdbefcab 7da81519"),
    );
    assert.equal(
      hex(deriveLeansphincsSeed(bip39, 0, 0, 0)),
      spaced("da68100c 9083065c 58cb3c42 fa862b46 56817ba9 858e14ce 8a62a433 b1310f9c"),
    );

    const slip39 = deriveMasterPrk(ROOT, "slip39", SALT);
    assert.equal(hex(slip39), spaced("9291ccaa 0fb2aa1f 3f32faaa 82ce1d02 29a71de0 16ae25c0 43a61bc2 c0b6b4b3"));
    assert.equal(
      hex(deriveSlhDsa128sSeed(slip39, 1, 1, 2)),
      spaced(
        "dd385520 17d9451b 556ad2ea 58b45e31 829bde45 34a1e75a 0e7b8344 4307b188 a512b411 4884a668 ec725113 dcbf1a3f",
      ),
    );
  });

  it("serializes the vector document exactly as the Python reference", () => {
    assert.equal(`${JSON.stringify(buildVectors(), null, 2)}\n`, runPython([REFERENCE, "--vectors"]));
  });

  it("matches the Python reference on boundary coordinates, salts and Unicode passphrases", () => {
    const flipped = range(0, 32);
    flipped[0] = 0x80;
    const inputs: readonly {
      readonly root: Uint8Array; readonly tag: PqSeedSourceTag; readonly salt: Uint8Array; readonly phrase: string;
      readonly scope: bigint; readonly account: number; readonly epoch: number;
    }[] = [
      { root: ROOT, tag: "slip39", salt: SALT, phrase: "", scope: UINT64_MAX, account: UINT32_MAX, epoch: UINT32_MAX },
      { root: flipped, tag: "bip39", salt: range(0, 200), phrase: "", scope: 2n ** 53n, account: 0, epoch: 1 },
      { root: ROOT, tag: "bip39", salt: NO_SALT, phrase: "TREZOR-passphrase-2026", scope: 1n, account: 3, epoch: 2 },
      { root: ROOT, tag: "bip39", salt: SALT, phrase: "TREZOR-passphrase-2026", scope: 0n, account: 0, epoch: 0 },
      { root: ROOT, tag: "bip39", salt: NO_SALT, phrase: "caf\u00e9-passphrase", scope: 0n, account: 0, epoch: 0 },
      { root: ROOT, tag: "bip39", salt: NO_SALT, phrase: "cafe\u0301-passphrase", scope: 0n, account: 0, epoch: 0 },
      // Longer than one SHA-512 block, with compatibility and supplementary characters.
      {
        root: ROOT, tag: "bip39", salt: SALT, phrase: `\ufb01${TWELVE_EMOJI.repeat(4)}`,
        scope: 0n, account: 9, epoch: 0,
      },
    ];
    const script = [
      "import json, sys",
      "from scripts.tools import glaux_pq_seed as gpq",
      "out = []",
      "for c in json.loads(sys.stdin.buffer.read()):",
      "    root, salt = bytes.fromhex(c['root']), bytes.fromhex(c['salt'])",
      "    prk = gpq.derive_master_prk(root, c['tag'], salt, bip39_passphrase=c['phrase'])",
      "    at = (int(c['scope']), c['account'], c['epoch'])",
      "    out.append([v.hex() for v in (",
      "        prk, gpq.derive_argon2_salt(root, c['tag']),",
      "        gpq.derive_slh_dsa_128s_seed(prk, *at), gpq.derive_slh_dsa_128s_pk_seed(prk, *at),",
      "        gpq.derive_ml_dsa_65_seed(prk, *at), gpq.derive_leansphincs_seed(prk, *at),",
      "        gpq.derive_leansphincs_pk_seed(prk, *at), *gpq.derive_leansphincs_keygen_seeds(prk, *at),",
      "        gpq.derive_leansphincs_60b_seed(prk, *at),",
      "    )])",
      "print(json.dumps(out))",
    ].join("\n");
    const expected = JSON.parse(runPython(["-c", script], inputs.map((input) => ({
      ...input, root: hex(input.root), salt: hex(input.salt), scope: String(input.scope),
    })))) as string[][];

    const actual = inputs.map(({ root, tag, salt, phrase, scope, account, epoch }) => {
      const prk = deriveMasterPrk(root, tag, salt, { bip39Passphrase: phrase });
      const lean = deriveLeansphincsKeygenSeeds(prk, scope, account, epoch);
      return [
        prk, deriveArgon2Salt(root, tag),
        deriveSlhDsa128sSeed(prk, scope, account, epoch), deriveSlhDsa128sPkSeed(prk, scope, account, epoch),
        deriveMlDsa65Seed(prk, scope, account, epoch), deriveLeansphincsSeed(prk, scope, account, epoch),
        deriveLeansphincsPkSeed(prk, scope, account, epoch), lean.skSeed, lean.skPrf, lean.pkSeed,
        deriveLeansphincs60bSeed(prk, scope, account, epoch),
      ].map(hex);
    });
    assert.deepEqual(actual, expected);
  });
});

describe("master PRK", () => {
  it("separates sources, wallet salts, passphrases and roots", () => {
    const flippedSalt = range(0xa0, 0xb0);
    flippedSalt[15] = 0xae;
    const flippedRoot = range(0, 32);
    flippedRoot[0] = 0x80;
    const prks = [
      deriveMasterPrk(ROOT, "bip39"),
      deriveMasterPrk(ROOT, "slip39"),
      deriveMasterPrk(ROOT, "bip39", SALT),
      deriveMasterPrk(ROOT, "slip39", SALT),
      deriveMasterPrk(ROOT, "bip39", flippedSalt),
      deriveMasterPrk(ROOT, "bip39", range(0xa0, 0xc0)),
      deriveMasterPrk(flippedRoot, "bip39", SALT),
      deriveMasterPrk(ROOT, "bip39", NO_SALT, { bip39Passphrase: "TREZOR-passphrase-2026" }),
      deriveMasterPrk(ROOT, "bip39", NO_SALT, { bip39Passphrase: "TREZOR-passphrase-2027" }),
      deriveMasterPrk(ROOT, "bip39", SALT, { bip39Passphrase: "TREZOR-passphrase-2026" }),
    ];
    assert.equal(new Set(prks.map(hex)).size, prks.length);
    assert.ok(prks.every((prk) => prk.length === 32));
    assert.notEqual(hex(deriveArgon2Salt(ROOT, "bip39")), hex(deriveArgon2Salt(ROOT, "slip39")));
    for (const derive of [deriveSlhDsa128sSeed, deriveMlDsa65Seed, deriveLeansphincsSeed, deriveLeansphincs60bSeed]) {
      assert.notEqual(hex(derive(prks[0] as Uint8Array, 0, 0)), hex(derive(prks[1] as Uint8Array, 0, 0)));
    }
  });

  it("requires a 256-bit root and a known source", () => {
    for (const length of [0, 16, 24, 31, 33, 48, 64]) {
      assert.throws(() => deriveMasterPrk(new Uint8Array(length), "bip39"), RangeError);
      assert.throws(() => deriveArgon2Salt(new Uint8Array(length), "bip39"), RangeError);
    }
    for (const root of ["00".repeat(32), Array.from(ROOT), null, undefined]) {
      assert.throws(() => deriveMasterPrk(root as never, "bip39"), TypeError);
    }
    for (const tag of ["", "BIP39", "bip32", "raw", "slip-0039", "toString", undefined, 39]) {
      assert.throws(() => deriveMasterPrk(ROOT, tag as never), RangeError);
      assert.throws(() => deriveArgon2Salt(ROOT, tag as never), RangeError);
    }
    assert.deepEqual([...VALID_SOURCE_TAGS], ["bip39", "slip39"]);
    assert.ok(Object.isFrozen(VALID_SOURCE_TAGS));
  });

  it("requires an empty wallet salt or at least 16 bytes", () => {
    for (const length of [1, 4, 6, 8, 15]) {
      assert.throws(() => deriveMasterPrk(ROOT, "bip39", new Uint8Array(length)), RangeError);
      assert.throws(() => deriveMasterPrk(ROOT, "slip39", new Uint8Array(length)), RangeError);
      assert.throws(
        () => deriveMasterPrk(ROOT, "bip39", new Uint8Array(length), { bip39Passphrase: "valid-pw" }), RangeError,
      );
    }
    assert.throws(() => deriveMasterPrk(ROOT, "bip39", "a".repeat(16) as never), TypeError);
    assert.equal(hex(deriveMasterPrk(ROOT, "bip39", undefined)), hex(deriveMasterPrk(ROOT, "bip39", NO_SALT)));
  });

  it("binds the BIP-39 passphrase after NFKD and refuses it with SLIP-0039", () => {
    const derive = (bip39Passphrase: string) => hex(deriveMasterPrk(ROOT, "bip39", NO_SALT, { bip39Passphrase }));
    assert.equal(derive("caf\u00e9-passphrase"), derive("cafe\u0301-passphrase"));
    assert.equal(derive(""), hex(deriveMasterPrk(ROOT, "bip39")));
    assert.equal(
      hex(deriveMasterPrk(ROOT, "bip39", NO_SALT, { bip39_passphrase: "TREZOR-passphrase-2026" })),
      derive("TREZOR-passphrase-2026"),
    );
    assert.throws(() => deriveMasterPrk(ROOT, "slip39", NO_SALT, { bip39Passphrase: "x" }), RangeError);
    assert.throws(() => derive("lone-\ud800-surrogate"), RangeError);
    assert.throws(() => derive("lone-\udc00-surrogate"), RangeError);
    for (const value of [undefined, null, 1234, utf8ToBytes("bytes")]) {
      assert.throws(() => derive(value as never), TypeError);
    }
    for (const options of [null, [], "passphrase", 1]) {
      assert.throws(() => deriveMasterPrk(ROOT, "bip39", NO_SALT, options as never), TypeError);
    }
  });

  it("ignores inherited options", () => {
    const inherited = Object.create({
      bip39Passphrase: "injected-from-prototype", rotationEpoch: 99, isActive: () => true,
    });
    const prk = deriveMasterPrk(ROOT, "bip39");
    assert.equal(hex(deriveMasterPrk(ROOT, "bip39", NO_SALT, inherited)), hex(prk));
    assert.deepEqual(scanAccountGap(prk, 0, 4, inherited), scanAccountGap(prk, 0, 4));
  });
});

describe("child seeds", () => {
  it("splits the SLH-DSA /sk and /pk labels", () => {
    const prk = deriveMasterPrk(ROOT, "bip39");
    const seed = deriveSlhDsa128sSeed(prk, 1, 7, 3);
    assert.equal(seed.length, 48);
    assert.equal(hex(seed.subarray(32)), hex(deriveSlhDsa128sPkSeed(prk, 1, 7, 3)));
    const chained = hkdfExpand(prk, info("slh-dsa-sha2-128s", 1n, 7, 3, "/sk"), 48);
    assert.equal(hex(seed.subarray(0, 32)), hex(chained.subarray(0, 32)));
    assert.notEqual(hex(seed.subarray(32)), hex(chained.subarray(32)));
    assert.equal(hex(seed.subarray(32)), hex(hkdfExpand(prk, info("slh-dsa-sha2-128s", 1n, 7, 3, "/pk"), 16)));
    assert.notEqual(hex(seed.subarray(32)), hex(seed.subarray(0, 16)));
    assert.notEqual(hex(seed.subarray(32)), hex(seed.subarray(16, 32)));
  });

  it("gives slhKeygen its seed layout", () => {
    const prk = deriveMasterPrk(ROOT, "bip39");
    const seed = deriveSlhDsa128sSeed(prk, 0, 0);
    const keys = slhKeygen(seed);
    assert.equal(keys.sk.slice(2, 2 + 96), hex(seed));
    assert.equal(keys.pk.slice(2, 2 + 32), hex(deriveSlhDsa128sPkSeed(prk, 0, 0)));
  });

  it("splits the leanSPHINCS-160 seed into three independent 20-byte parts", () => {
    const prk = deriveMasterPrk(ROOT, "bip39");
    const parts = deriveLeansphincsKeygenSeeds(prk, 1, 3, 2);
    const joined = deriveLeansphincs60bSeed(prk, 1, 3, 2);
    const subseed = deriveLeansphincsSeed(prk, 1, 3, 2);
    assert.equal(joined.length, LEANSPHINCS_KEYGEN_SEED_BYTES);
    assert.equal(subseed.length, 32);
    assert.equal(hex(joined), hex(parts.skSeed) + hex(parts.skPrf) + hex(parts.pkSeed));
    assert.equal(hex(parts.pkSeed), hex(deriveLeansphincsPkSeed(prk, 1, 3, 2)));
    const distinct = [parts.skSeed, parts.skPrf, parts.pkSeed, subseed.subarray(0, 20)];
    assert.ok(distinct.every((part) => part.length === 20));
    assert.equal(new Set(distinct.map(hex)).size, 4);
    const chained = hkdfExpand(prk, info("lean-sphincs-160", 1n, 3, 2, "/sk"), 60);
    assert.notEqual(hex(joined), hex(chained));
    assert.notEqual(hex(parts.pkSeed), hex(chained.subarray(40)));
  });

  it("isolates schemes, chains, accounts and epochs", () => {
    const prk = deriveMasterPrk(ROOT, "bip39", SALT);
    const coordinates: readonly (readonly [number | bigint, number, number])[] = [
      [0, 0, 0], [1, 0, 0], [11155111, 0, 0], [UINT64_MAX, 0, 0], [0, 1, 0], [0, UINT32_MAX, 0], [0, 0, 1],
      [0, 0, UINT32_MAX], [1, 2, 3], [1, 3, 2], [2, 1, 3],
    ];
    const seen = new Set<string>();
    for (const [derive, length] of [
      [deriveSlhDsa128sSeed, 48], [deriveMlDsa65Seed, 32], [deriveLeansphincsSeed, 32], [deriveLeansphincs60bSeed, 60],
    ] as const) {
      for (const [scope, account, epoch] of coordinates) {
        const seed = derive(prk, scope, account, epoch);
        assert.equal(seed.length, length);
        seen.add(hex(seed.subarray(0, 32)));
      }
      assert.equal(hex(derive(prk, 5, 6)), hex(derive(prk, 5n, 6, 0)));
    }
    assert.equal(seen.size, 4 * coordinates.length);
  });

  it("checks the PRK and every coordinate", () => {
    const prk = deriveMasterPrk(ROOT, "bip39");
    for (const derive of [
      deriveSlhDsa128sSeed, deriveSlhDsa128sPkSeed, deriveMlDsa65Seed, deriveLeansphincsSeed, deriveLeansphincsPkSeed,
      deriveLeansphincsKeygenSeeds, deriveLeansphincs60bSeed,
    ]) {
      for (const length of [0, 16, 31, 33]) {
        assert.throws(() => derive(new Uint8Array(length), 0, 0), RangeError);
      }
      assert.throws(() => derive(hex(prk) as never, 0, 0), TypeError);
      for (const scope of [-1, -1n, UINT64_MAX + 1n]) {
        assert.throws(() => derive(prk, scope, 0), RangeError);
      }
      for (const scope of [2 ** 53, 1.5, Number.NaN, true, "1", null]) {
        assert.throws(() => derive(prk, scope as never, 0), TypeError);
      }
      for (const index of [-1, UINT32_MAX + 1]) {
        assert.throws(() => derive(prk, 0, index), RangeError);
        assert.throws(() => derive(prk, 0, 0, index), RangeError);
      }
      for (const index of [0.5, Number.POSITIVE_INFINITY, 1n, true, "0", null]) {
        assert.throws(() => derive(prk, 0, index as never), TypeError);
        assert.throws(() => derive(prk, 0, 0, index as never), TypeError);
      }
    }
  });
});

describe("scanAccountGap", () => {
  const prk = deriveMasterPrk(ROOT, "bip39");

  it("returns the public window 0..15 by default", () => {
    const entries = scanAccountGap(prk, 0);
    assert.equal(entries.length, DEFAULT_GAP_LIMIT);
    entries.forEach((entry, index) => {
      assert.deepEqual(entry, {
        chain_scope: 0, account_idx: index, rotation_epoch: 0,
        pk_seed_hex: hex(deriveSlhDsa128sSeed(prk, 0, index).subarray(32)),
      });
    });
    assert.equal(new Set(entries.map((entry) => entry.pk_seed_hex)).size, DEFAULT_GAP_LIMIT);
    assert.equal(scanAccountGap(prk, 0, MAX_GAP_LIMIT).length, MAX_GAP_LIMIT);
  });

  it("stops after gapLimit consecutive inactive accounts", () => {
    const scan = (active: readonly number[]) => {
      const visited: number[] = [];
      const isActive = (entry: AccountGapEntry) => {
        visited.push(entry.account_idx);
        return active.includes(entry.account_idx);
      };
      const found = scanAccountGap(prk, 0, 16, 0, isActive);
      assert.deepEqual(scanAccountGap(prk, 0, 16, { isActive: (entry) => active.includes(entry.account_idx) }), found);
      return { found: found.map((entry) => entry.account_idx), visited };
    };
    assert.deepEqual(scan([]), { found: [], visited: [...range(0, 16)] });
    // 18 follows 15 inactive accounts and is reached. 35 follows 16 and is not.
    assert.deepEqual(scan([2, 18, 35]), { found: [2, 18], visited: [...range(0, 35)] });
  });

  it("never scans past the absolute bound", () => {
    let visited = 0;
    const found = scanAccountGap(prk, 0, 1, 0, () => {
      visited += 1;
      return true;
    });
    assert.equal(found.length, MAX_SCAN_TOTAL);
    assert.equal(visited, MAX_SCAN_TOTAL);
  });

  it("reads options, normalizes -0 and keeps large chain scopes exact", () => {
    const active = () => true;
    const first = scanAccountGap(prk, -0, 1, { rotationEpoch: -0 })[0] as AccountGapEntry;
    assert.ok(Object.is(first.chain_scope, 0));
    assert.ok(Object.is(first.rotation_epoch, 0));
    const rotated = scanAccountGap(prk, 1, 2, 7);
    assert.deepEqual(scanAccountGap(prk, 1n, 2, { rotationEpoch: 7 }), rotated);
    assert.deepEqual(scanAccountGap(prk, 1, 2, { rotation_epoch: 7 }), rotated);
    assert.equal(rotated[1]?.pk_seed_hex, hex(deriveSlhDsa128sPkSeed(prk, 1, 1, 7)));
    assert.equal(scanAccountGap(prk, 0, 1, { is_active: active }).length, MAX_SCAN_TOTAL);
    assert.equal(scanAccountGap(prk, 0, 1, { isActive: null }, active).length, 1);
    assert.equal(scanAccountGap(prk, UINT64_MAX, 1)[0]?.chain_scope, UINT64_MAX);
    assert.equal(scanAccountGap(prk, BigInt(Number.MAX_SAFE_INTEGER), 1)[0]?.chain_scope, Number.MAX_SAFE_INTEGER);
  });

  it("refuses invalid bounds and predicates", () => {
    for (const limit of [0, -1, MAX_GAP_LIMIT + 1, UINT32_MAX + 1]) {
      assert.throws(() => scanAccountGap(prk, 0, limit), RangeError);
    }
    assert.throws(() => scanAccountGap(prk, 0, 1.5), TypeError);
    assert.throws(() => scanAccountGap(new Uint8Array(16), 0), RangeError);
    assert.throws(() => scanAccountGap(prk, -1), RangeError);
    assert.throws(() => scanAccountGap(prk, 0, 16, -1), RangeError);
    for (const epoch of [null, [], "0"]) {
      assert.throws(() => scanAccountGap(prk, 0, 16, epoch as never), TypeError);
    }
    assert.throws(() => scanAccountGap(prk, 0, 16, 0, "bad" as never), TypeError);
    assert.throws(() => scanAccountGap(prk, 0, 16, { isActive: "bad" as never }), TypeError);
    // A promise is truthy: every account would read as active.
    assert.throws(() => scanAccountGap(prk, 0, 16, 0, (async () => false) as never), TypeError);
  });
});

describe("validateBackupPassphrase", () => {
  it("refuses short, numeric, repetitive and malformed text", () => {
    for (const text of REJECTED_PASSPHRASES) {
      assert.throws(() => validateBackupPassphrase(text), RangeError, JSON.stringify(text));
    }
    for (const value of [undefined, null, 123456789012, utf8ToBytes(STRONG)]) {
      assert.throws(() => validateBackupPassphrase(value as never), TypeError);
    }
  });

  it("accepts long varied text and counts code points", () => {
    for (const text of ACCEPTED_PASSPHRASES) {
      assert.doesNotThrow(() => validateBackupPassphrase(text), JSON.stringify(text));
    }
  });

  it("gives the verdicts of the Python reference", () => {
    const script = [
      "import json, sys",
      "from scripts.tools import glaux_pq_seed as gpq",
      "def accepted(text):",
      "    try:",
      "        gpq.validate_backup_passphrase(text)",
      "    except ValueError:",
      "        return False",
      "    return True",
      "print(json.dumps([accepted(text) for text in json.loads(sys.stdin.buffer.read())]))",
    ].join("\n");
    const verdicts = runPython(["-c", script], [...REJECTED_PASSPHRASES, ...ACCEPTED_PASSPHRASES]);
    assert.deepEqual(JSON.parse(verdicts),[...REJECTED_PASSPHRASES.map(() => false), ...ACCEPTED_PASSPHRASES.map(() => true)]);
  });
});

describe("memory clearing", () => {
  const freshSeed = () => deriveMlDsa65Seed(deriveMasterPrk(ROOT, "bip39"), 0, 0);

  it("zeroizes in place", () => {
    const seed = freshSeed();
    assert.ok(!isZero(seed));
    zeroize(seed);
    assert.ok(isZero(seed));
    const buffer = Buffer.from("sensitive-material");
    zeroize(buffer.subarray(0, 9));
    assert.equal(buffer.toString("latin1"), `${"\0".repeat(9)}-material`);
    for (const value of ["not_bytes", [1, 2], new ArrayBuffer(4), null]) {
      assert.throws(() => zeroize(value as never), TypeError);
    }
  });

  it("clears an ephemeral buffer after a return and after a throw", () => {
    const seed = freshSeed();
    const expected = hex(seed);
    assert.equal(ephemeralBuffer(seed, (buf) => hex(buf)), expected);
    assert.ok(isZero(seed));

    const thrown = freshSeed();
    assert.throws(
      () => ephemeralBuffer(thrown, () => {
        throw new Error("boom");
      }),
      /boom/,
    );
    assert.ok(isZero(thrown));
    assert.throws(() => ephemeralBuffer("seed" as never, () => 0), TypeError);
    assert.throws(() => ephemeralBuffer(freshSeed(), "callback" as never), TypeError);
  });

  it("keeps an ephemeral buffer until an asynchronous callback settles", async () => {
    const seed = freshSeed();
    const expected = hex(seed);
    const pending = ephemeralBuffer(seed, async (buf) => {
      await new Promise<void>((resolve) => setImmediate(resolve));
      return hex(buf);
    });
    assert.ok(!isZero(seed));
    assert.equal(await pending, expected);
    assert.ok(isZero(seed));

    const rejected = freshSeed();
    await assert.rejects(ephemeralBuffer(rejected, async () => {
      await Promise.resolve();
      throw new Error("boom");
    }), /boom/);
    assert.ok(isZero(rejected));
  });
});

describe("packaging", () => {
  it("re-exports every runtime symbol from the package entry point", () => {
    const entry = sdk as Readonly<Record<string, unknown>>;
    for (const [name, value] of Object.entries(pqSeed)) {
      assert.ok(Object.hasOwn(entry, name), name);
      assert.equal(entry[name], value, name);
    }
  });

  it("imports only @noble/hashes and the byte helpers", () => {
    const source = readFileSync(path.join(REPO_ROOT, "sdk", "src", "pqSeed.ts"), "utf8");
    assert.ok(source.startsWith("// SPDX-License-Identifier: MIT\n"));
    assert.deepEqual([...source.matchAll(/from "([^"]+)"/g)].map((match) => match[1]).sort(), [
      "./bytes.js", "@noble/hashes/hkdf", "@noble/hashes/pbkdf2", "@noble/hashes/sha256", "@noble/hashes/sha512",
    ]);
    assert.doesNotMatch(source, /node:|\bBuffer\b|\brequire\(/);
  });

  it("decodes a scanned public seed as canonical hex", () => {
    const [entry] = scanAccountGap(deriveMasterPrk(ROOT, "slip39"), 0, 1);
    assert.equal(hexToBytes(`0x${entry?.pk_seed_hex ?? ""}`, "pk_seed", 16).length, 16);
  });
});
