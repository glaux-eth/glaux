// SPDX-License-Identifier: MIT

/** ENSIP-5 post-quantum discovery: known answers, parity with the Python reference and adversarial refusals. */

import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { createHash, createHmac } from "node:crypto";
import { existsSync, readFileSync } from "node:fs";
import path from "node:path";
import { describe, it } from "node:test";

import * as direct from "../src/ensipPqDiscovery.js";
import * as sdk from "../src/index.js";
import {
  type CcipReadExpectations, type CcipSingleBlobParams, type EnsipPqDiscoveryErrorCode as DiscoveryErrorCode,
  type EnsipPqOnChainAccountState as OnChainAccountState, type EnsipPqRecoveryHint as RecoveryHint,
  type ParsedEnsip5Records,
  EnsipPqDiscoveryError as DiscoveryError, EnsipPqEnvelopeAuthError as EnvelopeAuthError,
  ENSIP_PQ_FLAG_CCIP_SINGLE_BLOB as FLAG_CCIP_SINGLE_BLOB, ENSIP_PQ_FLAG_GENERIC as FLAG_GENERIC,
  EnsipPqGuardianTopologyLeakError as GuardianTopologyLeakError, ENSIP_PQ_HEADER_LEN as HEADER_LEN,
  ENSIP_PQ_MAX_CIPHERTEXT_LEN as MAX_CIPHERTEXT_LEN, ENSIP_PQ_MAX_SAFE_UINT as MAX_SAFE_UINT,
  EnsipPqOnChainMismatchError as OnChainMismatchError, ENSIP_PQ_SINGLE_BLOB_SCHEMA as SINGLE_BLOB_SCHEMA,
  ENSIP_PQ_TAG_LEN as TAG_LEN, buildEnsipPqAad as buildAad, buildEnsipPqVectors, bytesToHex, hexToBytes,
  openEnsipPqEnvelope as openEnvelope, parseEnsip5Records, sealCcipSingleBlob, sealEnsipPqEnvelope as sealEnvelope,
  utf8ToBytes, validateCcipGatewayUrl, verifyAgainstOnchainState, verifyCcipReadResponse,
} from "../src/index.js";

const HERE: string = import.meta.dirname ?? path.join(process.cwd(), "test");
const REPO_ROOT = path.resolve(HERE, "..", "..");

const SLH = "slh-dsa-sha2-128s:v1";
const QUORUM = "erc8569-quorum:0xcf61b5e4";
const LEAN = "leansphincs-160:v1";
const shared = hexToBytes(`0x${"0123456789abcdef".repeat(4)}`);
const nonce = hexToBytes("0xa0a1a2a3a4a5a6a7b0b1b2b3b4b5b6b7");
const chainId = 11155111;
const account = `0x${"11".repeat(20)}`;
const verifier = `0x${"22".repeat(20)}`;
const recoveryModule = `0x${"33".repeat(20)}`;
const owner = `0x${"44".repeat(20)}`;
const ensNode = `0x${"55".repeat(32)}`;
const slhRoot = `0x${"aa".repeat(32)}`;
const quorumRoot = `0x${"bb".repeat(32)}`;
const leanRoot = `0x${"cc".repeat(40)}`;
const gatewayUrl = "https://ccip.example.invalid/v1/blob";

const state: OnChainAccountState = {
  chainId, accountAddress: account, ensNode, ensOwner: owner, ensExpectedOwner: owner, pqRoot: slhRoot, pqScheme: SLH,
  verifierAddress: verifier, recoveryModule,
};
const quorumState: OnChainAccountState = { ...state, pqRoot: quorumRoot, pqScheme: QUORUM };
const expected: CcipReadExpectations = {
  expectedChainId: chainId, expectedAccount: account, expectedPqRoot: slhRoot, expectedEnsNode: ensNode,
  expectedScheme: SLH,
};
const expectedQuorum: CcipReadExpectations = { ...expected, expectedPqRoot: quorumRoot, expectedScheme: QUORUM };

type ErrorClass = new (...args: never[]) => DiscoveryError;

function refuses(run: () => unknown, code: DiscoveryErrorCode, Expected: ErrorClass = DiscoveryError): void {
  assert.throws(run, (error: unknown) => {
    assert.ok(error instanceof DiscoveryError, `expected ${code}, got ${String(error)}`);
    assert.ok(error instanceof Expected, `${error.name} is not the expected class for ${code}`);
    assert.equal(error.code, code);
    assert.equal(error.message, `${code}: ${error.detail}`);
    return true;
  });
}

function leaks(run: () => unknown): void {
  refuses(run, "GUARDIAN_TOPOLOGY_LEAK", GuardianTopologyLeakError);
}

function codeOf(run: () => unknown): string {
  try {
    run();
    return "OK";
  } catch (error) {
    if (error instanceof DiscoveryError) {
      return error.code;
    }
    throw error;
  }
}

const sha256Hex = (bytes: Uint8Array) => `0x${createHash("sha256").update(bytes).digest("hex")}`;
const records = (extra: Record<string, string> = {}) => ({ "pq.scheme": SLH, "pq.root": slhRoot, ...extra });
const slhEip155 = () => parseEnsip5Records(records({ "pq.recovery": `eip155:${chainId}:${recoveryModule}` }));

function seal(recoveryHint: RecoveryHint, overrides: Partial<CcipSingleBlobParams> = {}): Uint8Array {
  return sealCcipSingleBlob(shared, {
    chainId, accountAddress: account, pqRoot: slhRoot, ensNode, scheme: SLH, recoveryHint, nonce, ...overrides,
  });
}

function sealQuorum(recoveryHint: RecoveryHint, overrides: Partial<CcipSingleBlobParams> = {}): Uint8Array {
  return seal(recoveryHint, { pqRoot: quorumRoot, scheme: QUORUM, ...overrides });
}

function parseQuorumBlob(blob: Uint8Array): ParsedEnsip5Records {
  return parseEnsip5Records({
    "pq.scheme": QUORUM, "pq.root": quorumRoot, "pq.recovery": `ccip-blob:v1:sha256=${sha256Hex(blob)}`,
    "pq.ccip_blob": bytesToHex(blob),
  });
}

/** A response that authenticates but carries arbitrary plaintext. */
function craft(plaintext: Uint8Array | object, root = slhRoot) {
  const bytes = plaintext instanceof Uint8Array ? plaintext : utf8ToBytes(JSON.stringify(plaintext));
  const blob = sealEnvelope(shared, bytes, buildAad(chainId, account, root, ensNode), {
    nonce, flags: FLAG_CCIP_SINGLE_BLOB,
  });
  return { blobCount: 1, blobHex: bytesToHex(blob) };
}

const slhPayload = {
  schema: SINGLE_BLOB_SCHEMA, chainId, account, pqRoot: slhRoot, ensNode, scheme: SLH, issuedAt: 0, expiresAt: 0,
  recoveryHint: {},
};

/** The exact canonical plaintext of an SLH-DSA blob without timestamps. */
function slhPlaintext(hintJson: string, chain = String(chainId)): string {
  return `{"account":"${account}","chainId":${chain},"ensNode":"${ensNode}","expiresAt":0,"issuedAt":0,` +
    `"pqRoot":"${slhRoot}","recoveryHint":${hintJson},"schema":"ensip5-pq-single-blob/v1","scheme":"${SLH}"}`;
}

/** Rebuild an envelope from its specification with `node:crypto`, without the implementation under test. */
function referenceEnvelope(aad: Uint8Array, plaintext: string, flags: number): string {
  const uint32 = (value: number) => {
    const out = Buffer.alloc(4);
    out.writeUInt32BE(value);
    return out;
  };
  const enc = createHmac("sha256", shared).update("glaux.ensip5.enc.v1").update(nonce).digest();
  const mac = createHmac("sha256", shared).update("glaux.ensip5.mac.v1").update(nonce).digest();
  const ciphertext = Buffer.from(plaintext, "utf8");
  for (let index = 0; index < ciphertext.length; index++) {
    const block = createHash("sha256").update(enc).update(nonce).update(uint32(Math.floor(index / 32))).digest();
    ciphertext[index] = (ciphertext[index] as number) ^ (block[index % 32] as number);
  }
  const header = Buffer.concat([Buffer.from("GPQD"), Buffer.from([1, flags]), nonce, uint32(ciphertext.length)]);
  const tag = createHmac("sha256", mac).update("glaux.ensip5.tag.v1").update(uint32(aad.length)).update(aad)
    .update(header).update(ciphertext).digest();
  return `0x${Buffer.concat([header, ciphertext, tag]).toString("hex")}`;
}

function runPython(args: readonly string[], input = ""): string {
  const venv = path.join(REPO_ROOT, ".venv", "bin", "python");
  const fromEnv = process.env.GLAUX_PYTHON;
  const python = fromEnv && existsSync(fromEnv) ? fromEnv : existsSync(venv) ? venv : "python3";
  const result = spawnSync(python, ["-X", "utf8", "-B", ...args], { cwd: REPO_ROOT, input, encoding: "utf8" });
  assert.equal(result.status, 0, result.error?.message ?? result.stderr);
  return result.stdout;
}

const AAD_PREFIX = `${Buffer.from("glaux.ensip5.pq-discovery.aad.v1").toString("hex")}0000000000aa36a7${"11".repeat(20)}`;

describe("ENSIP-5 discovery vectors", () => {
  it("matches the specification for every canonical vector", () => {
    const vectors = buildEnsipPqVectors();
    assert.equal(vectors.aadSlhHex, `0x${AAD_PREFIX}0020${"aa".repeat(32)}${"55".repeat(32)}`);
    assert.equal(vectors.aadLeanHex, `0x${AAD_PREFIX}0028${"cc".repeat(40)}${"55".repeat(32)}`);
    assert.equal(
      vectors.genericEnvelopeHex, referenceEnvelope(hexToBytes(vectors.aadSlhHex), '{"hint":"opaque-v1"}', 0),
    );
    const quorumAad = hexToBytes(`0x${AAD_PREFIX}0020${"bb".repeat(32)}${"55".repeat(32)}`);
    const plaintext =
      `{"account":"${account}","chainId":11155111,"ensNode":"${ensNode}","expiresAt":1800000000,` +
      `"issuedAt":1798000000,"pqRoot":"${quorumRoot}","recoveryHint":{"recoveryModule":"${recoveryModule}",` +
      `"sealedBundleDigest":"0x${"77".repeat(32)}"},"schema":"ensip5-pq-single-blob/v1","scheme":"${QUORUM}"}`;
    assert.equal(vectors.ccipBlobHex, referenceEnvelope(quorumAad, plaintext, 1));
    assert.equal(vectors.ccipBlobSha256, sha256Hex(hexToBytes(vectors.ccipBlobHex)));

    const common = {
      verified: true, authoritativeSource: "onchain_state", ensDiscoveryTrusted: false, chainId, account, ensNode,
      verifier,
    };
    assert.deepEqual(vectors.verifiedSlh, {
      ...common, scheme: SLH, pqRoot: slhRoot, recoveryMode: "eip155", recoveryModule, ccipVerified: false,
    });
    assert.deepEqual(vectors.verifiedCcip, {
      ...common, scheme: QUORUM, pqRoot: quorumRoot, recoveryMode: "ccip_blob", recoveryModule, ccipVerified: true,
    });
    assert.deepEqual(vectors.verifiedLean, {
      ...common, scheme: LEAN, pqRoot: leanRoot, recoveryMode: "none", recoveryModule: null, ccipVerified: false,
    });
    assert.deepEqual(vectors.negativeCodes, {
      ccipBlobDowngradeStripped: "CCIP_BLOB_REQUIRED",
      guardianLeakList: "GUARDIAN_TOPOLOGY_LEAK",
      missingTimestampExpiringBlob: "MISSING_TIMESTAMP",
      percentEncodedGatewayLeak: "GUARDIAN_TOPOLOGY_LEAK",
      schemeDowngrade: "SCHEME_DOWNGRADE",
      spoofedRoot: "PQ_ROOT_MISMATCH",
      unsafeChainIdOverflow: "INVALID_CHAIN_ID",
      wrongChainAad: "TAG_VERIFICATION_FAILED",
    });
  });

  it("prints the same vector document as the Python reference, byte for byte", () => {
    const python = runPython(["scripts/tools/ensip_pq_discovery.py", "--vectors"]);
    assert.equal(`${JSON.stringify(buildEnsipPqVectors(), null, 2)}\n`, python);
  });

  it("gives the same refusal codes as the Python reference", () => {
    const urls = [
      gatewayUrl, "https://ccip.example.invalid", "https://ccip.example.invalid:/v1", "HTTPS://ccip.example.invalid/v1",
      "http://ccip.example.invalid/v1", "", " https://h/v1", "https:///v1", "https://h:0/v1", "https://h:80:80/v1",
      "https://h:65536/v1", "https://[h/v1", "https://[::1]/v1", "https://user@h/v1", "https://a..b/v1", "https://-h/v1",
      "https://%67uardian.example.invalid/v1", "https://h?x", "https://h/v1?", "https://h/v1#", "https://h/v1\\7",
      "https://h/v1%5c7", "https://h/v1/../x", "https://h/v1/%2e%2E/x", "https://h/v1/%", "https://h/v1/%4",
      "https://h/v1/%41", "https://h/v1/%ZZ", "https://h/v1/%FF", "https://h/v1/%00", "https://h/v1/%2567uardian",
      "https://h/v1/%67uardian", "https://h/v1/%6Dember", "https://h/v1/lookup/{id}", "https://h/v1/%7Bid%7D",
      "https://h/v1/7", "https://h/v1/%37", "https://h/v1/%D9%A3", `https://h/v1/${recoveryModule}`,
      `https://h/v1/%30x${"33".repeat(20)}`, `https://h/v1/${"33".repeat(20)}`, "https://h/v1/loo%E2%84%AAup",
      "https://h/v1/gu%61rd%C4%B1an", "https://h/v1/%C5%BFigner",
      "https://127.0.0.1/v1", "https://127.0.0.01/v1", "https://1.2.3.999/v1", "https://example.1/v1",
      'https://h/v1/a"b', "https://h/v1/a^b", "https://h/v1/a%5Eb", "https://h/v1/blob%3Fpart",
      "https://guardians.example.invalid/v1", "https://h/v1/threshold", "https://h/v1/blob%23meta",
    ];
    const recoveries = [
      "", recoveryModule, `0X${"33".repeat(20)}`, `${account},${owner}`, `${account}${owner}`, "guardians=2-of-3",
      "guard\u0131ans", "\u017figner", "ma\u0131lto:x", "http:x", "eip155:1", "eip155:0:x", `eip155:01:${recoveryModule}`,
      `eip155:1:${recoveryModule}`, `eip155:1:${recoveryModule}\n`, `eip155:1:0x${"00".repeat(20)}`,
      `eip155:${2n ** 53n}:${recoveryModule}`, `eip155:${"9".repeat(5000)}:${recoveryModule}`, "a b", "a\u0085b",
      `ccip-blob:v1:sha256=0x${"00".repeat(32)}`, `ccip-blob:v1:sha256=0x${"ab".repeat(32)}`, "ccip-blob:v2:sha256=0x",
    ];
    const names = [
      "pq.extra", " PQ.root", "\u001cpq.root", "\ufeffpq.root", "Pq.Scheme", "pq.guardians", "com.example",
      "SIGNER", "guard\u0130an",
    ];
    const schemes = [
      SLH, "", " ecdsa", "ECDSA", "ecdsa:v1", "P-256", "p256k", "rsa-dkim", "none", "bls12", "toString", "__proto__",
      "SLH-DSA-SHA2-128S:v1", `${SLH}\u0085`, `\ufeff${SLH}`,
    ];
    const hints: readonly RecoveryHint[] = [
      {}, { a: [account, { b: owner }] }, { [account]: 1, x: owner }, { nested: { threshold: 2 } }, { note: account },
      { recoveryModule: 7 }, { recoveryModule: `0x${"00".repeat(20)}` }, { recoveryChainId: 0 }, { recoveryChainId: true },
      { value: 1.5 }, { value: 2 ** 60 }, { value: -5, deep: [null, true, "\u2028\u007f"] },
    ];
    const script = [
      "import json, sys",
      "from scripts.tools import ensip_pq_discovery as d",
      "q = json.load(sys.stdin)",
      "def code(run):",
      "    try:",
      "        run()",
      "    except d.DiscoveryError as error:",
      "        return error.code",
      "    return 'OK'",
      "def parse(**extra):",
      "    return d.parse_ensip5_records({'pq.scheme': q['scheme'], 'pq.root': q['root'], **extra})",
      "def seal(hint):",
      "    return d.seal_ccip_single_blob(bytes(32), chain_id=1, account_address=q['account'], pq_root=q['root'],",
      "        ens_node=q['node'], scheme=q['scheme'], recovery_hint=hint)",
      "print(json.dumps({",
      "    'urls': [code(lambda: d.validate_ccip_gateway_url(u)) for u in q['urls']],",
      "    'recoveries': [code(lambda: parse(**{'pq.recovery': r})) for r in q['recoveries']],",
      "    'names': [code(lambda: parse(**{n: 'x'})) for n in q['names']],",
      "    'schemes': [code(lambda: parse(**{'pq.scheme': s})) for s in q['schemes']],",
      "    'hints': [code(lambda: seal(h)) for h in q['hints']],",
      "}))",
    ].join("\n");
    const input = { urls, recoveries, names, schemes, hints, account, node: ensNode, root: slhRoot, scheme: SLH };
    const python = JSON.parse(runPython(["-c", script], JSON.stringify(input))) as Record<string, string[]>;
    const compare = <T>(group: string, cases: readonly T[], run: (item: T) => unknown) => cases.forEach((item, index) => {
      assert.equal(codeOf(() => run(item)), python[group]?.[index], `${group}: ${JSON.stringify(item).slice(0, 120)}`);
    });
    compare("urls", urls, validateCcipGatewayUrl);
    compare("recoveries", recoveries, (value) => parseEnsip5Records(records({ "pq.recovery": value })));
    compare("names", names, (value) => parseEnsip5Records(records({ [value]: "x" })));
    compare("schemes", schemes, (value) => parseEnsip5Records(records({ "pq.scheme": value })));
    compare("hints", hints, (value) => seal(value));
  });
});

describe("ENSIP-5 record parsing", () => {
  it("normalizes valid records", () => {
    const parsed = parseEnsip5Records(records({
      "pq.root": `0x${"AA".repeat(32)}`, "pq.recovery": `eip155:${chainId}:${recoveryModule}`, "com.example": "ignored",
    }));
    assert.deepEqual(parsed, {
      scheme: SLH, pqRoot: slhRoot, rootBytesLen: 32, recoveryKind: "eip155",
      recoveryRaw: `eip155:${chainId}:${recoveryModule}`, recoveryChainId: chainId, recoveryAddress: recoveryModule,
      recoveryBlobSha256: null, ccipBlobHex: null,
    });
    assert.ok(Object.isFrozen(parsed));
    assert.equal(parseEnsip5Records({ "pq.scheme": LEAN, "pq.root": leanRoot }).rootBytesLen, 40);
  });

  it("refuses missing, malformed, zero and wrong-length records", () => {
    for (const bad of [null, undefined, [], "records"]) {
      refuses(() => parseEnsip5Records(bad as never), "INVALID_RECORDS");
    }
    refuses(() => parseEnsip5Records({ "pq.root": slhRoot }), "MISSING_SCHEME");
    refuses(() => parseEnsip5Records({ "pq.scheme": SLH }), "MISSING_PQ_ROOT");
    refuses(() => parseEnsip5Records({ "pq.scheme": null, "pq.root": slhRoot }), "INVALID_TYPE");
    refuses(() => parseEnsip5Records({ "pq.scheme": SLH, "pq.root": leanRoot }), "INVALID_PQ_ROOT");
    refuses(() => parseEnsip5Records({ "pq.scheme": LEAN, "pq.root": slhRoot }), "INVALID_PQ_ROOT");
    refuses(() => parseEnsip5Records(records({ "pq.root": `0x${"aa".repeat(31)}  ` })), "INVALID_PQ_ROOT");
    refuses(() => parseEnsip5Records(records({ "pq.root": `0x${"00".repeat(32)}` })), "ZERO_PQ_ROOT");
    refuses(() => parseEnsip5Records(records({ "pq.extra": "unexpected" })), "UNSUPPORTED_PQ_RECORD");
    refuses(() => parseEnsip5Records(records({ "pq.recovery": "module" })), "INVALID_RECOVERY_RECORD");
    for (const digits of [String(2n ** 53n), "9007199254740993", "9".repeat(5000)]) {
      refuses(
        () => parseEnsip5Records(records({ "pq.recovery": `eip155:${digits}:${recoveryModule}` })), "INVALID_CHAIN_ID",
      );
    }
  });

  it("refuses classical schemes and Object.prototype names", () => {
    for (const scheme of ["ecdsa", "secp256k1:v1", "p256", "P-256", "webauthn:v1", "ed25519", "rsa-dkim", "none"]) {
      refuses(() => parseEnsip5Records(records({ "pq.scheme": scheme })), "SCHEME_DOWNGRADE");
    }
    for (const scheme of ["toString", "constructor", "valueOf"]) {
      refuses(() => parseEnsip5Records(records({ "pq.scheme": scheme })), "UNSUPPORTED_SCHEME");
    }
  });

  it("refuses guardian topology in pq.recovery and in record keys", () => {
    for (const recovery of [
      `${account},${recoveryModule}`, `["${account}","${recoveryModule}"]`, recoveryModule, `0X${"11".repeat(20)}`,
      "guardians=2-of-3", "https://gateway.example.invalid/guardian/0", "mailto:recovery@example.invalid",
    ]) {
      leaks(() => parseEnsip5Records(records({ "pq.recovery": recovery })));
    }
    for (const name of ["pq.guardians", "signer", "guard\u0131an", "guard\u0130an", "\u017figner", "thre\u017fhold"]) {
      leaks(() => parseEnsip5Records(records({ [name]: account })));
    }
  });

  it("reads own properties only", () => {
    const inherited = Object.create({ "pq.recovery": `eip155:1:${recoveryModule}` }) as Record<string, string>;
    Object.assign(inherited, records());
    assert.equal(parseEnsip5Records(inherited).recoveryKind, "none");
  });

  it("accepts pq.ccip_blob only as a committed single-blob envelope", () => {
    const blob = seal({ recoveryModule });
    const hex = bytesToHex(blob);
    const reference = (bytes: Uint8Array) => `ccip-blob:v1:sha256=${sha256Hex(bytes)}`;
    const parse = (recovery: string, value: string) => () =>
      parseEnsip5Records(records({ "pq.recovery": recovery, "pq.ccip_blob": value }));
    assert.equal(parse(reference(blob), hex)().ccipBlobHex, hex);

    refuses(parse(`eip155:1:${recoveryModule}`, hex), "UNBOUND_CCIP_BLOB");
    refuses(() => parseEnsip5Records(records({ "pq.ccip_blob": hex })), "UNBOUND_CCIP_BLOB");
    refuses(parse(`ccip-blob:v1:sha256=0x${"ab".repeat(32)}`, hex), "CCIP_BLOB_HASH_MISMATCH");
    const generic = sealEnvelope(shared, utf8ToBytes("{}"), buildAad(chainId, account, slhRoot, ensNode), { nonce });
    refuses(parse(reference(generic), bytesToHex(generic)), "INVALID_CCIP_BLOB");
    for (const bad of [`${hex}00`, hex.slice(0, -2), `0x475051440101${" ".repeat(106)}`, `0x4750${" ".repeat(120)}`]) {
      refuses(parse(reference(blob), bad), "INVALID_CCIP_BLOB");
    }
  });
});

describe("ENSIP-5 discovery envelope", () => {
  const aad = buildAad(chainId, account, slhRoot, ensNode);

  it("uses fixed wire constants even if callers mutate the exported byte arrays", () => {
    const publicBytes = [
      sdk.ENSIP_PQ_ENVELOPE_MAGIC, sdk.ENSIP_PQ_AAD_DOMAIN, sdk.ENSIP_PQ_ENC_KEY_DOMAIN,
      sdk.ENSIP_PQ_MAC_KEY_DOMAIN, sdk.ENSIP_PQ_TAG_DOMAIN,
    ];
    const originals = publicBytes.map((bytes) => [bytes, bytes.slice()] as const);
    const vectors = buildEnsipPqVectors();
    try {
      for (const bytes of publicBytes) {
        bytes.fill(0);
      }
      assert.deepEqual(buildEnsipPqVectors(), vectors);
    } finally {
      for (const [bytes, original] of originals) {
        bytes.set(original);
      }
    }
  });

  it("round-trips every keystream boundary and draws a fresh nonce", () => {
    for (const length of [1, 31, 32, 33, 64, 1000, MAX_CIPHERTEXT_LEN]) {
      const plaintext = new Uint8Array(length).fill(0x5a);
      const envelope = sealEnvelope(shared, plaintext, aad);
      assert.equal(envelope.length, HEADER_LEN + length + TAG_LEN);
      const opened = openEnvelope(shared, envelope, aad, { expectedFlags: FLAG_GENERIC });
      assert.deepEqual(opened.plaintext, plaintext);
      assert.equal(opened.flags, FLAG_GENERIC);
    }
    const first = sealEnvelope(shared, utf8ToBytes("x"), aad);
    assert.notDeepEqual(first, sealEnvelope(shared, utf8ToBytes("x"), aad));
  });

  it("refuses an envelope replayed to another chain, account, root or node", () => {
    const envelope = sealEnvelope(shared, utf8ToBytes("opaque"), aad, { nonce });
    for (const wrong of [
      buildAad(1, account, slhRoot, ensNode),
      buildAad(chainId, `0x${"77".repeat(20)}`, slhRoot, ensNode),
      buildAad(chainId, account, `0x${"ef".repeat(32)}`, ensNode),
      buildAad(chainId, account, slhRoot, `0x${"66".repeat(32)}`),
    ]) {
      refuses(() => openEnvelope(shared, envelope, wrong), "TAG_VERIFICATION_FAILED", EnvelopeAuthError);
    }
    refuses(() => openEnvelope(new Uint8Array(32), envelope, aad), "TAG_VERIFICATION_FAILED", EnvelopeAuthError);
  });

  it("refuses a change to any byte", () => {
    const envelope = sealEnvelope(shared, utf8ToBytes("opaque"), aad, { nonce });
    for (let index = 0; index < envelope.length; index++) {
      const tampered = envelope.slice();
      tampered[index] = (tampered[index] as number) ^ 1;
      const code: DiscoveryErrorCode =
        index < 4 || (index >= 22 && index < 26) ? "MALFORMED_ENVELOPE"
          : index === 4 ? "UNSUPPORTED_VERSION" : "TAG_VERIFICATION_FAILED";
      refuses(() => openEnvelope(shared, tampered, aad), code, EnvelopeAuthError);
    }
  });

  it("refuses malformed inputs and mismatched flags", () => {
    const text = utf8ToBytes("x");
    const envelope = sealEnvelope(shared, text, aad, { nonce });
    refuses(() => sealEnvelope(shared.subarray(1), text, aad), "INVALID_KEY", EnvelopeAuthError);
    refuses(() => sealEnvelope(shared, new Uint8Array(0), aad), "INVALID_PLAINTEXT", EnvelopeAuthError);
    refuses(() => sealEnvelope(shared, new Uint8Array(MAX_CIPHERTEXT_LEN + 1), aad), "INVALID_PLAINTEXT");
    refuses(() => sealEnvelope(shared, text, new Uint8Array(0)), "INVALID_AAD", EnvelopeAuthError);
    refuses(() => sealEnvelope(shared, text, aad, { flags: 2 }), "INVALID_FLAGS", EnvelopeAuthError);
    refuses(() => sealEnvelope(shared, text, aad, { nonce: nonce.subarray(1) }), "INVALID_NONCE", EnvelopeAuthError);
    refuses(() => openEnvelope(new Uint8Array(31), envelope, aad), "INVALID_KEY", EnvelopeAuthError);
    refuses(() => openEnvelope(shared, envelope.subarray(0, 58), aad), "MALFORMED_ENVELOPE", EnvelopeAuthError);
    refuses(() => openEnvelope(shared, envelope, new Uint8Array(0)), "INVALID_AAD", EnvelopeAuthError);
    const flagged = envelope.slice();
    flagged[5] = 2;
    refuses(() => openEnvelope(shared, flagged, aad), "INVALID_FLAGS", EnvelopeAuthError);
    refuses(
      () => openEnvelope(shared, envelope, aad, { expectedFlags: FLAG_CCIP_SINGLE_BLOB }), "FLAGS_MISMATCH",
      EnvelopeAuthError,
    );
  });

  it("refuses chain IDs that JSON cannot carry exactly", () => {
    for (const bad of [0, -1, 1.5, Number.NaN, true, "1", 2 ** 53, 2n ** 53n, 2n ** 64n - 1n, 0n]) {
      refuses(() => buildAad(bad as never, account, slhRoot, ensNode), "INVALID_CHAIN_ID");
    }
    assert.deepEqual(buildAad(BigInt(chainId), account, slhRoot, ensNode), aad);
    refuses(() => buildAad(1, `0x${"00".repeat(20)}`, slhRoot, ensNode), "ZERO_ADDRESS");
    refuses(() => buildAad(1, account, `0x${"aa".repeat(33)}`, ensNode), "INVALID_PQ_ROOT");
    refuses(() => buildAad(1, account, slhRoot, `0x${"00".repeat(32)}`), "ZERO_BYTES32");
  });
});

describe("single-blob CCIP-Read", () => {
  function assertBlobIs(blob: Uint8Array, plaintext: string, chain: number | bigint = chainId): void {
    const aad = buildAad(chain, account, slhRoot, ensNode);
    assert.equal(Buffer.from(openEnvelope(shared, blob, aad).plaintext).toString("utf8"), plaintext);
    assert.equal(bytesToHex(blob), referenceEnvelope(aad, plaintext, FLAG_CCIP_SINGLE_BLOB));
  }

  it("seals the canonical JSON that Python produces", () => {
    const hint = JSON.parse(
      `{"recoveryModule":"${recoveryModule}","label":"caf\\u00e9-\\ud83e\\udd89","del\\u007fkey":"del\\u007fvalue",` +
      '"__proto__":{"tag":"safe"}}',
    ) as RecoveryHint;
    assertBlobIs(seal(hint), slhPlaintext(
      '{"__proto__":{"tag":"safe"},"del\\u007fkey":"del\\u007fvalue","label":"caf\\u00e9-\\ud83e\\udd89",' +
      `"recoveryModule":"${recoveryModule}"}`,
    ));
    assertBlobIs(seal({ "10": "ten", "2": "two", "\uff00": 1, "\u{1f989}": 2, recoveryModule }), slhPlaintext(
      `{"10":"ten","2":"two","recoveryModule":"${recoveryModule}","\\uff00":1,"\\ud83e\\udd89":2}`,
    ));
    const largest = seal({ recoveryModule }, { chainId: BigInt(MAX_SAFE_UINT) });
    assertBlobIs(largest, slhPlaintext(`{"recoveryModule":"${recoveryModule}"}`, "9007199254740991"), MAX_SAFE_UINT);
  });

  it("refuses values that canonical JSON cannot represent", () => {
    for (const value of [1.5, Number.NaN, 2 ** 53, 1n, undefined, new Date(0), new Map(), new Uint8Array(1), [, 1]]) {
      refuses(() => seal({ value }), "INVALID_JSON_VALUE");
    }
    refuses(() => seal([] as never), "INVALID_RECOVERY_HINT");
    refuses(() => seal({}, { issuedAt: 10, expiresAt: 10 }), "INVALID_TIMESTAMP");
    refuses(() => seal({}, { issuedAt: -1 }), "INVALID_TIMESTAMP");
    refuses(() => seal({}, { scheme: "ecdsa" }), "SCHEME_DOWNGRADE");
    const sparse = [, 1];
    Object.setPrototypeOf(sparse, Object.assign(Object.create(Array.prototype) as object, { 0: "inherited" }));
    refuses(() => seal({ value: sparse }), "INVALID_JSON_VALUE");
  });

  it("refuses guardian lists anywhere in a recovery hint", () => {
    const upper = [`0X${"11".repeat(20)}`, `0X${"44".repeat(20)}`];
    for (const hint of [
      { g1: account, g2: owner }, { entries: [{ a: account }, { b: owner }] }, { [account]: "one", [owner]: "two" },
      { recoveryModule, extra: owner }, { recoveryModule, items: [account, owner] }, { g1: upper[0], g2: upper[1] },
      { guardians: 3 }, { deep: { threshold: 2 } }, { "\u017figner": 1 },
    ] as readonly RecoveryHint[]) {
      leaks(() => seal(hint));
    }
  });

  it("verifies a blob and refuses tampering, replay and expiry", () => {
    const blob = sealQuorum({ recoveryModule }, { issuedAt: 1798000000, expiresAt: 1799000000 });
    const response = { blobCount: 1, gatewayUrl, blobHex: bytesToHex(blob) };
    const payload = verifyCcipReadResponse(response, shared, { ...expectedQuorum, now: 1798999999 });
    assert.equal(payload.schema, SINGLE_BLOB_SCHEMA);
    assert.deepEqual(payload.recoveryHint, { recoveryModule });

    const verify = (changes: Partial<CcipReadExpectations>, blobHex: string = response.blobHex) => () =>
      verifyCcipReadResponse({ ...response, blobHex }, shared, { ...expectedQuorum, now: 1798999999, ...changes });
    const tampered = blob.slice();
    tampered[30] = (tampered[30] as number) ^ 1;
    refuses(verify({}, bytesToHex(tampered)), "TAG_VERIFICATION_FAILED", EnvelopeAuthError);
    refuses(verify({}, `${response.blobHex}  `), "MALFORMED_ENVELOPE", EnvelopeAuthError);
    refuses(verify({ expectedChainId: 1 }), "TAG_VERIFICATION_FAILED", EnvelopeAuthError);
    refuses(verify({ now: 1799000000 }), "CCIP_BLOB_EXPIRED", OnChainMismatchError);
    refuses(verify({ now: null }), "MISSING_TIMESTAMP", OnChainMismatchError);
    refuses(verify({ now: undefined }), "MISSING_TIMESTAMP", OnChainMismatchError);
    for (const now of [Number.NaN, -1, 1.5, true]) {
      refuses(verify({ now: now as never }), "INVALID_TIMESTAMP");
    }
  });

  it("refuses responses with several blobs or any unencrypted metadata", () => {
    for (const response of [
      { blobCount: 2, blobs: ["0x00", "0x01"] }, { blobHex: "0x00", guardians: [] },
      { blobCount: 1, blobHex: "0x00", guardianCount: 3 }, { blobCount: true, blobHex: "0x00" },
      { blobCount: null, blobHex: "0x00" }, { blobCount: 2, blobHex: "0x00" },
      { blobCount: 1, blobHex: "0x00", gatewayUrl: `${gatewayUrl}/0` },
    ]) {
      leaks(() => verifyCcipReadResponse(response as never, shared, expected));
    }
    refuses(() => verifyCcipReadResponse(null as never, shared, expected), "INVALID_CCIP_RESPONSE");
    refuses(() => verifyCcipReadResponse({ blobCount: 1 } as never, shared, expected), "INVALID_TYPE");
  });

  it("requires an explicit own blob count of one", () => {
    const blobHex = bytesToHex(seal({}));
    leaks(() => verifyCcipReadResponse({ blobHex } as never, shared, expected));
    const response = Object.assign(Object.create({ blobCount: 1 }) as { blobCount: number }, { blobHex });
    leaks(() => verifyCcipReadResponse(response, shared, expected));
  });

  it("requires own expected bindings and an own timestamp for an expiring payload", () => {
    const response = { blobCount: 1, blobHex: bytesToHex(seal({}, { expiresAt: 300 })) };
    const inheritedBindings = Object.create(expected) as CcipReadExpectations;
    refuses(() => verifyCcipReadResponse(response, shared, inheritedBindings), "INVALID_TYPE");
    const inheritedTime = Object.assign(Object.create({ now: 100 }) as CcipReadExpectations, expected);
    refuses(() => verifyCcipReadResponse(response, shared, inheritedTime), "MISSING_TIMESTAMP", OnChainMismatchError);
  });

  it("refuses authenticated payloads that are malformed or bound to other fields", () => {
    const malformed: readonly (object | Uint8Array)[] = [
      { ...slhPayload, issuedAt: 100, expiresAt: -1 }, { ...slhPayload, issuedAt: 200, expiresAt: 100 },
      { ...slhPayload, issuedAt: null }, { ...slhPayload, recoveryHint: null }, { ...slhPayload, recoveryHint: [] },
      { ...slhPayload, chainId: true }, utf8ToBytes("{"), Uint8Array.of(0x22, 0xff, 0x22),
    ];
    for (const payload of malformed) {
      refuses(
        () => verifyCcipReadResponse(craft(payload), shared, { ...expected, now: 150 }), "MALFORMED_PAYLOAD",
        EnvelopeAuthError,
      );
    }
    const mismatches: readonly (readonly [object, DiscoveryErrorCode])[] = [
      [{ chainId: 1 }, "CHAIN_ID_MISMATCH"],
      [{ account: owner }, "ACCOUNT_MISMATCH"],
      [{ account: `0X${"11".repeat(20)}` }, "ACCOUNT_MISMATCH"],
      [{ account: `${account.slice(0, -1)}\u00e9` }, "ACCOUNT_MISMATCH"],
      [{ account: `${account.slice(0, -1)}\ud800` }, "ACCOUNT_MISMATCH"],
      [{ pqRoot: quorumRoot }, "PQ_ROOT_MISMATCH"],
      [{ ensNode: slhRoot }, "ENS_NODE_MISMATCH"],
      [{ scheme: QUORUM }, "SCHEME_MISMATCH"],
    ];
    for (const [changes, code] of mismatches) {
      refuses(
        () => verifyCcipReadResponse(craft({ ...slhPayload, ...changes }), shared, expected), code, OnChainMismatchError,
      );
    }
    refuses(() => verifyCcipReadResponse(craft({ ...slhPayload, schema: "v2" }), shared, expected), "INVALID_SCHEMA");
    leaks(() => verifyCcipReadResponse(
      craft({ ...slhPayload, recoveryHint: { list: [account, owner] } }), shared, expected,
    ));
    leaks(() => verifyCcipReadResponse(craft({ ...slhPayload, guardianCount: 3 }), shared, expected));
    refuses(
      () => verifyCcipReadResponse(craft({ ...slhPayload, extra: "unsupported" }), shared, expected),
      "MALFORMED_PAYLOAD", EnvelopeAuthError,
    );
  });
});

describe("CCIP-Read gateway URL", () => {
  it("accepts opaque endpoints unchanged", () => {
    for (const url of [
      gatewayUrl, "https://ccip.example.invalid:8443/v1/blob", "https://h/v1/%D9%A3", "https://h", "https://127.0.0.1/v1",
    ]) {
      assert.equal(validateCcipGatewayUrl(url), url);
    }
  });

  it("refuses per-guardian lookups, encoded or not", () => {
    for (const suffix of [
      "guardian/1", "blob?guardian=0", recoveryModule, "lookup/{id}", "%67uardian/0", "%2567uardian",
      `%30x${"33".repeat(20)}`, "33".repeat(20), "blob/0", "blob?", "blob#", "loo%E2%84%AAup",
      "threshold", "blob%3Fpart", "blob%23meta",
    ]) {
      leaks(() => validateCcipGatewayUrl(`https://ccip.example.invalid/v1/${suffix}`));
    }
  });

  it("refuses guardian metadata in the hostname", () => {
    leaks(() => validateCcipGatewayUrl("https://guardians.example.invalid/v1/blob"));
    leaks(() => validateCcipGatewayUrl(`https://${recoveryModule}.example.invalid/v1/blob`));
  });

  it("refuses malformed URLs and URLs that a client would rewrite", () => {
    for (const url of [
      ` ${gatewayUrl}`, "http://h/v1", "https://@h/v1", "https://h:99999/v1", "https://h:0/v1", "https://h:00/v1",
      "https://h/v1/%ZZ", "https://ccip.example.invalid\\guardian\\0", "https://h/v1\\7", "https://h/v1%5C7",
      "https://h/v1/../blob", "https://[h/v1", "https://%67uardian.example.invalid/v1", "https://1.2.3.999/v1",
      'https://h/v1/a"b',
    ]) {
      refuses(() => validateCcipGatewayUrl(url), "INVALID_GATEWAY_URL");
    }
    refuses(() => validateCcipGatewayUrl(7 as never), "INVALID_TYPE");
  });
});

describe("on-chain cross-check", () => {
  it("returns on-chain values for matching records", () => {
    const result = verifyAgainstOnchainState(slhEip155(), state);
    assert.equal(result.verified, true);
    assert.equal(result.authoritativeSource, "onchain_state");
    assert.equal(result.ensDiscoveryTrusted, false);
    assert.equal(result.pqRoot, slhRoot);
    assert.equal(result.recoveryMode, "eip155");
  });

  it("refuses a spoofed root, scheme, module or chain and a stripped recovery record", () => {
    const mismatch = (changes: Record<string, string>, code: DiscoveryErrorCode, onchain = state) => refuses(
      () => verifyAgainstOnchainState(parseEnsip5Records(records(changes)), onchain), code, OnChainMismatchError,
    );
    const recovery = { "pq.recovery": `eip155:${chainId}:${recoveryModule}` };
    mismatch({ ...recovery, "pq.root": `0x${"de".repeat(32)}` }, "PQ_ROOT_MISMATCH");
    mismatch({ ...recovery, "pq.root": quorumRoot }, "SCHEME_MISMATCH", quorumState);
    mismatch({ "pq.recovery": `eip155:${chainId}:0x${"99".repeat(20)}` }, "RECOVERY_MODULE_MISMATCH");
    mismatch({ "pq.recovery": `eip155:1:${recoveryModule}` }, "RECOVERY_CHAIN_MISMATCH");
    mismatch({}, "RECOVERY_MISSING_IN_ENS");
    mismatch(recovery, "RECOVERY_UNEXPECTED", { ...state, recoveryModule: null });
  });

  it("refuses an expired or transferred name", () => {
    refuses(
      () => verifyAgainstOnchainState(slhEip155(), { ...state, ensExpired: true }), "ENS_NAME_EXPIRED",
      OnChainMismatchError,
    );
    refuses(
      () => verifyAgainstOnchainState(slhEip155(), { ...state, ensOwner: `0x${"88".repeat(20)}` }),
      "ENS_NAME_TRANSFERRED", OnChainMismatchError,
    );
  });

  it("requires the pinned blob even when pq.recovery is downgraded or stripped", () => {
    const pinned = { ...state, allowedCcipBlobHash: `0x${"ab".repeat(32)}` };
    refuses(() => verifyAgainstOnchainState(slhEip155(), pinned), "CCIP_BLOB_REQUIRED", OnChainMismatchError);
    refuses(
      () => verifyAgainstOnchainState(parseEnsip5Records(records()), { ...pinned, recoveryModule: null }),
      "CCIP_BLOB_REQUIRED", OnChainMismatchError,
    );
  });

  it("authenticates a CCIP blob and checks its recovery hint", () => {
    const blob = sealQuorum({ recoveryModule }, { issuedAt: 1798000000, expiresAt: 1799000000 });
    const parsed = parseQuorumBlob(blob);
    const pinned = { ...quorumState, allowedCcipBlobHash: sha256Hex(blob) };
    const options = { ccipEnvelopeKey: shared, ccipGatewayUrl: gatewayUrl, now: 1798500000 };
    assert.equal(verifyAgainstOnchainState(parsed, pinned, options).ccipVerified, true);

    const check = (
      onchain: OnChainAccountState, code: DiscoveryErrorCode, changes: object = {}, records5 = parsed,
    ) => refuses(
      () => verifyAgainstOnchainState(records5, onchain, { ...options, ...changes }), code, OnChainMismatchError,
    );
    check(pinned, "MISSING_CCIP_KEY", { ccipEnvelopeKey: null });
    check(pinned, "MISSING_TIMESTAMP", { now: undefined });
    check(pinned, "CCIP_BLOB_EXPIRED", { now: 1799000000 });
    check({ ...pinned, allowedCcipBlobHash: `0x${"ab".repeat(32)}` }, "CCIP_BLOB_HASH_MISMATCH");
    check({ ...pinned, recoveryChainId: 10 }, "RECOVERY_CHAIN_MISMATCH");
    check({ ...pinned, recoveryModule: owner }, "RECOVERY_MODULE_MISMATCH");
    check({ ...pinned, recoveryModule: null }, "RECOVERY_UNEXPECTED");
    check(pinned, "MISSING_CCIP_BLOB", {}, { ...parsed, ccipBlobHex: null });
    check(quorumState, "RECOVERY_MODULE_MISMATCH", {}, parseQuorumBlob(sealQuorum({ note: "no module" })));
    leaks(() => verifyAgainstOnchainState(parsed, pinned, { ...options, ccipGatewayUrl: `${gatewayUrl}/0` }));
    refuses(
      () => verifyAgainstOnchainState(parsed, pinned, { ...options, ccipEnvelopeKey: new Uint8Array(32) }),
      "TAG_VERIFICATION_FAILED", EnvelopeAuthError,
    );
  });

  it("recomputes the digest of a directly built record object", () => {
    const first = sealQuorum({ recoveryModule, v: 1 });
    const second = sealQuorum({ recoveryModule, v: 2 }, { nonce: hexToBytes("0xb0b1b2b3b4b5b6b7a0a1a2a3a4a5a6a7") });
    const forged: ParsedEnsip5Records = { ...parseQuorumBlob(first), ccipBlobHex: bytesToHex(second) };
    for (const allowedCcipBlobHash of [sha256Hex(first), null]) {
      refuses(
        () => verifyAgainstOnchainState(forged, { ...quorumState, allowedCcipBlobHash }, { ccipEnvelopeKey: shared }),
        "CCIP_BLOB_HASH_MISMATCH", OnChainMismatchError,
      );
    }
  });

  it("refuses a directly built record object with an unbound blob", () => {
    const ccipBlobHex = bytesToHex(seal({ recoveryModule }));
    refuses(() => verifyAgainstOnchainState({ ...slhEip155(), ccipBlobHex }, state), "UNBOUND_CCIP_BLOB");
  });

  it("requires an own envelope key and timestamp from the on-chain verification caller", () => {
    const parsed = parseQuorumBlob(sealQuorum({ recoveryModule }, { expiresAt: 300 }));
    const inherited = Object.create({ ccipEnvelopeKey: shared, now: 100 }) as sdk.VerifyEnsipPqOnchainOptions;
    refuses(() => verifyAgainstOnchainState(parsed, quorumState, inherited), "MISSING_CCIP_KEY", OnChainMismatchError);
    const ownKey = Object.assign(inherited, { ccipEnvelopeKey: shared });
    refuses(() => verifyAgainstOnchainState(parsed, quorumState, ownKey), "MISSING_TIMESTAMP", OnChainMismatchError);
  });

  it("refuses malformed state and record objects", () => {
    const parsed = slhEip155();
    const invalid: readonly (readonly [object, DiscoveryErrorCode])[] = [
      [{ chainId: 0 }, "INVALID_CHAIN_ID"], [{ accountAddress: "0x" }, "INVALID_ADDRESS"],
      [{ verifierAddress: `0x${"00".repeat(20)}` }, "ZERO_ADDRESS"], [{ ensNode: undefined }, "INVALID_TYPE"],
      [{ ensOwner: `0x${"00".repeat(20)}` }, "ZERO_ADDRESS"], [{ pqScheme: "ecdsa" }, "SCHEME_DOWNGRADE"],
      [{ pqRoot: `0x${"00".repeat(32)}` }, "ZERO_PQ_ROOT"], [{ ensExpired: "no" }, "INVALID_TYPE"],
      [{ ensExpired: null }, "INVALID_TYPE"], [{ recoveryModule: "0x" }, "INVALID_ADDRESS"],
      [{ recoveryChainId: -1 }, "INVALID_CHAIN_ID"], [{ allowedCcipBlobHash: "0x" }, "INVALID_BYTES32"],
    ];
    for (const [changes, code] of invalid) {
      refuses(() => verifyAgainstOnchainState(parsed, { ...state, ...changes }), code);
    }
    refuses(() => verifyAgainstOnchainState(null as never, state), "INVALID_TYPE");
    refuses(() => verifyAgainstOnchainState(parsed, null as never), "INVALID_TYPE");
    refuses(() => verifyAgainstOnchainState(parsed, state, { now: Number.NaN }), "INVALID_TIMESTAMP");
    refuses(
      () => verifyAgainstOnchainState({ ...parsed, recoveryKind: "other" as never }, state), "INVALID_RECOVERY_RECORD",
    );
    refuses(() => verifyAgainstOnchainState({ ...parsed, scheme: "p256" as never }, state), "SCHEME_DOWNGRADE");
    // The state must carry its own fields: an inherited one is absent.
    refuses(() => verifyAgainstOnchainState(parsed, Object.create(state) as OnChainAccountState), "INVALID_CHAIN_ID");
  });
});

describe("package surface", () => {
  it("re-exports discovery members under feature-specific names where needed", () => {
    const root = sdk as unknown as Record<string, unknown>;
    const aliases: Record<string, string> = {
      DiscoveryError: "EnsipPqDiscoveryError",
      EnvelopeAuthError: "EnsipPqEnvelopeAuthError",
      GuardianTopologyLeakError: "EnsipPqGuardianTopologyLeakError",
      OnChainMismatchError: "EnsipPqOnChainMismatchError",
      SUPPORTED_PQ_SCHEMES: "ENSIP_PQ_SUPPORTED_SCHEMES",
      buildAad: "buildEnsipPqAad",
      generateParityVectors: "buildEnsipPqVectors",
      openEnvelope: "openEnsipPqEnvelope",
      sealEnvelope: "sealEnsipPqEnvelope",
    };
    for (const [name, value] of Object.entries(direct)) {
      const exported = aliases[name] ?? (/^[A-Z_]+$/.test(name) ? `ENSIP_PQ_${name}` : name);
      assert.equal(root[exported], value, exported);
      if (exported !== name) {
        assert.equal(Object.hasOwn(root, name), false, name);
      }
    }
  });

  it("imports only the SHA-256 and HMAC packages and the byte helpers", () => {
    const source = readFileSync(path.join(HERE, "..", "src", "ensipPqDiscovery.ts"), "utf8");
    const imports = Array.from(source.matchAll(/\bfrom "([^"]+)"/g), (match) => match[1]);
    assert.deepEqual(imports, ["@noble/hashes/hmac", "@noble/hashes/sha256", "./bytes.js"]);
  });
});
