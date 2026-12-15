// SPDX-License-Identifier: MIT

/**
 * Cross-language round-trip parity between `@glaux-eth/sdk` TypeScript codecs and Python oracle + recovery codecs.
 */

import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { existsSync, readFileSync } from "node:fs";
import path from "node:path";
import { describe, it } from "node:test";

import { keccak_256 } from "@noble/hashes/sha3";

import {
  CommitmentError,
  DAILY_AUTHORIZATION_TYPE,
  DAILY_AUTHORIZATION_TYPEHASH,
  PQ_POLICY_OPERATION_TYPE,
  PQ_POLICY_OPERATION_TYPEHASH,
  ZERO_WORD,
  buildStarkMerkleTree,
  bytesToHex,
  decodeStarkPerOpSignature,
  encodeStarkPerOpSignature,
  encodeStarkUserOpSignature,
  hashStarkBatchHeader,
  hashStarkKeySet,
  verifyStarkPerOpSignature,
  hashStarkPublicInputs,
  utf8ToBytes,
  type Hex,
  type Hex32,
  decodeConfigCalldata,
  decodeExecute4337Calldata,
  decodeGlauxEntryCalldata,
  decodeInitializeCalldata,
  decodeMigraCalldata,
  decodePqCertCalldata,
  decodePqSetModuleCalldata,
  decodePqSpendCalldata,
  decodePublishConfigCalldata,
  decodeSpendCalldata,
  decodeUpdateAndSpendCalldata,
  decodeUpgradeCalldata,
  decodeUserOpSignature,
  encodeConfigCalldata,
  encodeExecute4337Calldata,
  encodeGlauxEntryCalldata,
  encodeInitializeCalldata,
  encodeMigraCalldata,
  encodePqCertCalldata,
  encodePqSetModuleCalldata,
  encodePqSpendCalldata,
  encodePublishConfigCalldata,
  encodeSpendCalldata,
  encodeUpdateAndSpendCalldata,
  encodeUpgradeCalldata,
  encodeUserOpSignature,
  hexToBytes,
  pqOpeningRoot,
  rebuildUpdateBlockTransport,
  upgradeDigest,
  upgradeDigestFor,
} from "../src/index.js";


const HERE: string = import.meta.dirname ?? path.join(process.cwd(), "test");
const REPO_ROOT = path.resolve(HERE, "..", "..");
const VECTOR_ROOT = path.join(REPO_ROOT, "test", "vectors", "codec");

function findPython(): string {
  const fromEnv = process.env.GLAUX_PYTHON;
  if (fromEnv && existsSync(fromEnv)) {
    return fromEnv;
  }
  const venv = path.join(REPO_ROOT, ".venv", "bin", "python");
  if (existsSync(venv)) {
    return venv;
  }
  return "python3";
}

function runPythonParity(payload: Record<string, unknown>): Record<string, any> {
  const py = findPython();
  const script = [
    "import json, sys",
    "sys.path.insert(0, 'scripts/oracle')",
    "from glaux_oracle import encoding as oe",
    "from glaux_oracle import digest as od",
    "from scripts.recovery import codec as rc",
    "req = json.loads(sys.stdin.read())",
    "out = {}",
    "for k, item in req.get('ops', {}).items():",
    "    raw = bytes.fromhex(item['hex'][2:])",
    "    mode_pq = bool(item.get('modePq', False))",
    "    legacy_module = k in ('migra', 'pqMod') and 'init_policy_hash' not in oe.Migra.__dataclass_fields__",
    "    if legacy_module:",
    "        # Validate the shared fields with the v0.5 oracle and check the new policy independently.",
    "        split = len(raw) - 2 * 7889",
    "        policy = raw[split - 32:split]",
    "        assert policy == bytes.fromhex(item['policy'][2:])",
    "        raw = raw[:split - 32] + raw[split:]",
    "    op = oe.parse_operation(raw, mode_pq=mode_pq)",
    "    reenc = oe.encode_operation(op)",
    "    if legacy_module:",
    "        reenc = reenc[:-2 * 7889] + policy + reenc[-2 * 7889:]",
    "    out[k] = '0x' + reenc.hex()",
    "if 'upgrade' in req:",
    "    upgrade = req['upgrade']",
    "    raw = bytes.fromhex(upgrade['hex'][2:])",
    "    op = oe.parse_upgrade_envelope(raw)",
    "    assert isinstance(op, oe.Upgrade)",
    "    clone = bytes.fromhex(upgrade['account'][2:])",
    "    out['upgradeDigest'] = '0x' + od.upgrade_digest(clone, op.destination, op.code_hash, op.n, op.valid_until, op.opening.pq_root).hex()",
    "    out['upgrade'] = '0x' + oe.encode_operation(op).hex()",
    "if 'userOpSig' in req:",
    "    raw = bytes.fromhex(req['userOpSig'][2:])",
    "    val = oe.parse_user_op_signature(raw)",
    "    re_oracle = oe.encode_user_op_signature(val)",
    "    re_rec = rc.encode_userop_signature(rc.parse_userop_signature(raw))",
    "    assert re_oracle == re_rec",
    "    out['userOpSig'] = '0x' + re_oracle.hex()",
    "if 'entryCalldata' in req:",
    "    raw = bytes.fromhex(req['entryCalldata'][2:])",
    "    ent = rc.parse_entry_payload(raw)",
    "    out['entryCalldata'] = '0x' + rc.encode_entry_payload(ent).hex()",
    "if 'rebuild' in req:",
    "    rb = req['rebuild']",
    "    blk_bytes = bytes.fromhex(rb['blockHex'][2:])",
    "    blk, end = rc.parse_update_block(blk_bytes, 0)",
    "    assert end == len(blk_bytes)",
    "    slots = tuple(bytes.fromhex(h[2:]) for h in rb['slotHashes'])",
    "    new_pq_root = bytes.fromhex(rb['pqRoot'][2:])",
    "    new_salt = bytes.fromhex(rb['salt'][2:])",
    "    new_x = rc.crypto.x_hash(new_pq_root, new_salt)",
    "    new_c = rc.crypto.config_commitment(len(slots), slots, new_x)",
    "    new_opening = rc.CurveOpening(",
    "        n=blk.opening.n,",
    "        i0=blk.opening.i0,",
    "        i1=blk.opening.i1,",
    "        kind0=blk.opening.kind0,",
    "        key0=blk.opening.key0,",
    "        kind1=blk.opening.kind1,",
    "        key1=blk.opening.key1,",
    "        slot_hashes=slots,",
    "        x=new_x,",
    "        c=new_c,",
    "    )",
    "    rebuilt = rc.rebuild_update_block_opening(",
    "        blk, new_opening=new_opening, new_pq_root=new_pq_root, new_old_salt=new_salt",
    "    )",
    "    out['rebuild'] = '0x' + rc.encode_update_block(rebuilt).hex()",
    "print(json.dumps(out))",
  ].join("\n");

  const res = spawnSync(py, ["-c", script], {
    cwd: REPO_ROOT,
    input: JSON.stringify(payload),
    encoding: "utf8",
  });
  assert.equal(res.status, 0, `python parity failed (${res.status}): ${res.stderr}`);
  return JSON.parse(res.stdout) as Record<string, any>;
}

function firstValidOp(file: string, selector: string, modePq?: boolean): Hex {
  const doc = JSON.parse(readFileSync(path.join(VECTOR_ROOT, file), "utf8")) as {
    readonly vectors: readonly {
      readonly id: string;
      readonly calldata: Hex;
      readonly pre: { readonly modePq?: boolean };
      readonly expected: { readonly status: string; readonly selector?: string };
    }[];
  };
  const found = doc.vectors.find(
    (v) =>
      v.expected.status === "ok" &&
      !v.id.includes("/mut/") &&
      v.expected.selector === selector &&
      (modePq === undefined || Boolean(v.pre.modePq) === modePq),
  );
  assert.ok(found, `missing vector for ${selector} in ${file}`);
  return found.calldata;
}

describe("TypeScript <-> Python round-trip parity", () => {
  it("matches the Python upgrade envelopes and account-bound signing digest", () => {
    const pqSpendHex = firstValidOp("codec-operation-2.json", "SEL_PQ_SPEND");
    const { opening, pair } = decodePqSpendCalldata(pqSpendHex);
    const account = `0x${"78".repeat(20)}` as const;
    const target = `0x${"12".repeat(20)}` as const;
    const codeHash = `0x${"34".repeat(32)}` as const;
    const epoch = 0xff00ff00;
    const expiry = 0x123456789an;
    const root = pqOpeningRoot(opening);
    const activation = encodeUpgradeCalldata({ tag: 0, epoch, expiry, target, codeHash, opening, pair });
    const scheme = encodeUpgradeCalldata({ tag: 1, payload: "0xdeadbeef01" });
    const activationHex = `0x${Buffer.from(activation).toString("hex")}` as const;
    const schemeHex = `0x${Buffer.from(scheme).toString("hex")}` as const;
    const out = runPythonParity({ upgrade: { account, hex: activationHex }, ops: { scheme: { hex: schemeHex } } });
    assert.equal(out.upgrade, activationHex);
    assert.equal(out.scheme, schemeHex);
    assert.deepEqual(decodeUpgradeCalldata(out.upgrade), { tag: 0, epoch, expiry, target, codeHash, opening, pair });
    assert.equal(upgradeDigest(account, target, codeHash, epoch, expiry, root), out.upgradeDigest);
    assert.equal(upgradeDigestFor(account, target, codeHash, epoch, expiry, root), out.upgradeDigest);
    assert.notEqual(upgradeDigest(target, target, codeHash, epoch, expiry, root), out.upgradeDigest);
  });

  it("matches Python oracle and recovery codecs byte-for-byte across all operation families", () => {
    const spendHex = firstValidOp("codec-operation-3.json", "SEL_SPEND");
    const updSpendHex = firstValidOp("codec-operation-3.json", "SEL_UPDATE_SPEND");
    const execHex = firstValidOp("codec-operation-3.json", "SEL_EXEC4337");
    const pqCertHashHex = firstValidOp("codec-operation-1.json", "SEL_PQ_CERT", false);
    const pqCertPqHex = firstValidOp("codec-operation-1.json", "SEL_PQ_CERT", true);
    const migraHex = firstValidOp("codec-operation-2.json", "SEL_MIGRA");
    const pqSpendHex = firstValidOp("codec-operation-2.json", "SEL_PQ_SPEND");
    const pqModHex = firstValidOp("codec-operation-3.json", "SEL_PQ_MODULE");
    const publishHex = firstValidOp("codec-operation-10.json", "SEL_PUBLISH");
    const initHex = firstValidOp("codec-operation-10.json", "SEL_INIT");

    const op4Doc = JSON.parse(readFileSync(path.join(VECTOR_ROOT, "codec-operation-4.json"), "utf8")) as {
      readonly vectors: readonly {
        readonly id: string;
        readonly calldata: Hex;
        readonly pre: { readonly form: string };
        readonly expected: { readonly status: string; readonly selector?: string };
      }[];
    };
    const configVec = op4Doc.vectors.find((v) => {
      if (v.expected.status !== "ok" || v.expected.selector !== "SEL_CONFIG" || v.id.includes("/mut/")) return false;
      const b = decodeConfigCalldata(hexToBytes(v.calldata)).block;
      return b.op === 1 && b.index < b.opening.slotHashes.length;
    });
    assert.ok(configVec);
    const configHex = configVec.calldata;
    const userOpSigVec = op4Doc.vectors.find(
      (v) => v.expected.status === "ok" && !v.id.includes("/mut/") && v.pre.form === "userOpSignature",
    );
    assert.ok(userOpSigVec);

    const entryDoc = JSON.parse(readFileSync(path.join(VECTOR_ROOT, "codec-entryPrefix.json"), "utf8")) as {
      readonly vectors: readonly { readonly id: string; readonly calldata: Hex; readonly expected: { readonly status: string } }[];
    };
    const entryVec = entryDoc.vectors.find((v) => v.expected.status === "ok" && !v.id.includes("/mut/"));
    assert.ok(entryVec);

    // Re-encode each operation via TS SDK first, then pass TS output into Python oracle/recovery parsers.
    const cfg = decodeConfigCalldata(hexToBytes(configHex));
    const tsBlock = cfg.block;
    assert.ok(tsBlock.op !== 4);
    const n = tsBlock.opening.slotHashes.length;
    const newSlots: Hex32[] = [...tsBlock.opening.slotHashes];
    const other = [0, 1, 2, 3].slice(0, n).find((i) => i !== tsBlock.opening.i0 && i !== tsBlock.opening.i1);
    assert.ok(other !== undefined);
    newSlots[other] = `0x${"42".repeat(32)}` as Hex32;
    const newPqRoot = `0x${"55".repeat(32)}` as Hex32;
    const newSalt = `0x${"77".repeat(32)}` as Hex32;
    const tsRebuilt = rebuildUpdateBlockTransport(tsBlock, { n, slotHashes: newSlots, pqRoot: newPqRoot, salt: newSalt });

    const blockDoc = JSON.parse(readFileSync(path.join(VECTOR_ROOT, "codec-updateBlock.json"), "utf8")) as {
      readonly vectors: readonly {
        readonly id: string;
        readonly calldata: Hex;
        readonly pre: { readonly offset: string };
        readonly expected: { readonly status: string; readonly end: string };
      }[];
    };
    void blockDoc;

    const tsBlockHex = `0x${Buffer.from(encodeConfigCalldata(cfg).subarray(4)).toString("hex")}` as Hex;
    const tsRebuiltHex = `0x${Buffer.from(encodeConfigCalldata({ block: tsRebuilt }).subarray(4)).toString("hex")}` as Hex;

    const payload = {
      ops: {
        spend: { hex: `0x${Buffer.from(encodeSpendCalldata(decodeSpendCalldata(spendHex))).toString("hex")}` },
        updSpend: { hex: `0x${Buffer.from(encodeUpdateAndSpendCalldata(decodeUpdateAndSpendCalldata(updSpendHex))).toString("hex")}` },
        exec: { hex: `0x${Buffer.from(encodeExecute4337Calldata(decodeExecute4337Calldata(execHex))).toString("hex")}` },
        config: { hex: `0x${Buffer.from(encodeConfigCalldata(cfg)).toString("hex")}` },
        pqCertHash: { hex: `0x${Buffer.from(encodePqCertCalldata(decodePqCertCalldata(pqCertHashHex, false))).toString("hex")}`, modePq: false },
        pqCertPq: { hex: `0x${Buffer.from(encodePqCertCalldata(decodePqCertCalldata(pqCertPqHex, true))).toString("hex")}`, modePq: true },
        migra: { hex: `0x${Buffer.from(encodeMigraCalldata(decodeMigraCalldata(migraHex))).toString("hex")}`, modePq: true },
        pqSpend: { hex: `0x${Buffer.from(encodePqSpendCalldata(decodePqSpendCalldata(pqSpendHex))).toString("hex")}`, modePq: true },
        pqMod: { hex: `0x${Buffer.from(encodePqSetModuleCalldata(decodePqSetModuleCalldata(pqModHex))).toString("hex")}`, modePq: true },
        publish: { hex: `0x${Buffer.from(encodePublishConfigCalldata(decodePublishConfigCalldata(publishHex))).toString("hex")}` },
        init: { hex: `0x${Buffer.from(encodeInitializeCalldata(decodeInitializeCalldata(initHex))).toString("hex")}` },
      },
      userOpSig: `0x${Buffer.from(encodeUserOpSignature(decodeUserOpSignature(userOpSigVec.calldata))).toString("hex")}`,
      entryCalldata: `0x${Buffer.from(encodeGlauxEntryCalldata(decodeGlauxEntryCalldata(entryVec.calldata))).toString("hex")}`,
      rebuild: {
        blockHex: tsBlockHex,
        slotHashes: newSlots,
        pqRoot: newPqRoot,
        salt: newSalt,
      },
    };

    const pyOut = runPythonParity(payload);
    assert.equal(pyOut.spend, spendHex);
    assert.equal(pyOut.updSpend, updSpendHex);
    assert.equal(pyOut.exec, execHex);
    assert.equal(pyOut.config, configHex);
    assert.equal(pyOut.pqCertHash, pqCertHashHex);
    assert.equal(pyOut.pqCertPq, pqCertPqHex);
    assert.equal(pyOut.migra, migraHex);
    assert.equal(pyOut.pqSpend, pqSpendHex);
    assert.equal(pyOut.pqMod, pqModHex);
    assert.equal(pyOut.publish, publishHex);
    assert.equal(pyOut.init, initHex);
    assert.equal(pyOut.userOpSig, userOpSigVec.calldata);
    assert.equal(pyOut.entryCalldata, entryVec.calldata);
    assert.equal(pyOut.rebuild, tsRebuiltHex);
  });
});

describe("post-quantum module parity", () => {
  for (const [file, name, type, hash, expected] of [
    ["GlauxPqPolicyModule.sol", "POLICY_OP_TYPEHASH", PQ_POLICY_OPERATION_TYPE, PQ_POLICY_OPERATION_TYPEHASH,
      "0x633c00d8a49ae1eb15fb8fb49c7d8505e9cbca77282a39357af6372df8cf82c0"],
    ["GlauxPqDailyModule.sol", "DAILY_AUTH_TYPEHASH", DAILY_AUTHORIZATION_TYPE, DAILY_AUTHORIZATION_TYPEHASH,
      "0x262b393fb4c21279eaac1fd87f3e0fe5b16cf47eb8c864a01b7ec7f12f17df67"],
  ] as const) {
    it(`${name} hashes the type declared in ${file}`, () => {
      const source = readFileSync(path.join(REPO_ROOT, "src/modules", file), "utf8");
      const declaration = new RegExp(String.raw`bytes32\s+public\s+constant\s+${name}\s*=\s*keccak256\(\s*((?:"[^"]*"\s*)+)\);`);
      const fragments = declaration.exec(source)?.[1];
      assert.ok(fragments);
      const solidityType = Array.from(fragments.matchAll(/"([^"]*)"/g), match => match[1]).join("");
      assert.equal(solidityType, type);
      assert.equal(bytesToHex(keccak_256(utf8ToBytes(solidityType))), hash);
      assert.equal(hash, expected);
    });
  }

  it("matches Python P2SPX commitments, encoding and scheme isolation", () => {
    const script = `
import json
from scripts.tools import pq_stark_batch_codec as c
packed = c.PackedUserOperation(b"b"*20, 7, b"", b"", c.ZERO32, 50000, c.ZERO32, b"")
digest = c.user_op_hash(c.packed_user_op_hash(packed), b"e"*20, 1)
op = c.BatchOp(digest, packed.sender, packed.nonce, (b"k"*32,), c.SCHEME_P2SPX)
header, signatures = c.build_batch([op], chain_id=1, entry_point=b"e"*20, aggregator=b"g"*20,
                                    program_id=b"p"*32, batch_seq=1, valid_until=1800000000)
sig = c.decode_per_op_signature(signatures[0])
args = dict(user_op_hash=op.user_op_hash, sender=op.sender, nonce=op.nonce,
            expected_header_hash=c.header_hash(header), valid_until=header.valid_until,
            op_count=1, merkle_batch_root=header.merkle_batch_root)
leaf = c.verify_per_op_signature(sig, expected_scheme_id=3, **args)
try:
    c.verify_per_op_signature(sig, expected_scheme_id=1, **args)
except c.CodecError as error:
    assert "schemeId" in str(error)
else:
    raise AssertionError("wrong scheme accepted")
print(json.dumps(["0x" + x.hex() for x in (leaf, header.merkle_batch_root, signatures[0])]))
`;
    const result = spawnSync(findPython(), ["-c", script], { cwd: REPO_ROOT, encoding: "utf8" });
    assert.equal(result.status, 0, result.error?.message ?? result.stderr);
    const [leaf, root, bare] = JSON.parse(result.stdout) as [Hex32, Hex32, Hex];
    const sig = decodeStarkPerOpSignature(bare);
    assert.equal(sig.schemeId, 3);
    assert.equal(encodeStarkPerOpSignature(sig), bare);
    const params = {
      userOp: {
        sender: `0x${"62".repeat(20)}`, nonce: 7n, initCode: "0x", callData: "0x", accountGasLimits: ZERO_WORD,
        preVerificationGas: 50_000n, gasFees: ZERO_WORD, paymasterAndData: "0x", signature: bare,
      },
      chainId: 1, entryPoint: `0x${"65".repeat(20)}`,
      record: { merkleBatchRoot: root, opCount: 1, validUntil: 1_800_000_000n },
    } as const;
    const verified = verifyStarkPerOpSignature({ ...params, expectedSchemeId: 3 });
    assert.ok(verified.ok);
    assert.equal(verified.opLeaf, leaf);
    assert.deepEqual(verifyStarkPerOpSignature({ ...params, expectedSchemeId: 1 }), { ok: false, error: "UnsupportedScheme" });
    assert.equal(buildStarkMerkleTree([leaf]).root, root);
  });

  it("matches every Python path, header, public input and bare or wrapped signature", () => {
    const counts = [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 50];
    const word = (n: number): Hex32 => `0x${n.toString(16).padStart(64, "0")}`;
    const leaves = Array.from({ length: Math.max(...counts) }, (_, i) => word(i + 1));
    const prefix = bytesToHex(Uint8Array.from({ length: 60 }, (_, i) => i));
    const script = `
import json, sys
from scripts.tools import pq_stark_batch_codec as c

def hx(b):
    return "0x" + b.hex()

request = json.load(sys.stdin)
leaves = [bytes.fromhex(x[2:]) for x in request["leaves"]]
prefix = bytes(range(60))
batches = []
for n in request["counts"]:
    root, paths = c.build_merkle_tree(leaves[:n])
    header = c.BatchHeader(1, 8453, b"a"*20, b"b"*20, 7, b"p"*32, n, root, 1800000000, b"v"*32)
    digest = c.header_hash(header)
    signatures = []
    for i, path in enumerate(paths):
        ids = (leaves[0], leaves[1]) if i % 2 else (leaves[0],)
        sig = c.PerOpSignature(digest, i, 1, header.valid_until, ids, tuple(path))
        bare = c.encode_per_op_signature(sig)
        wrapped = c.encode_per_op_signature(sig, 60, envelope=prefix)
        assert c.decode_per_op_signature(bare) == c.decode_per_op_signature(wrapped, 60) == sig
        signatures.append([hx(bare), hx(wrapped)])
    batches.append(dict(root=hx(root), depth=c.ceil_log2(n), paths=[list(map(hx, p)) for p in paths],
                        headerHash=hx(digest), publicInputsHash=hx(c.public_inputs_hash(header.program_id, header)),
                        signatures=signatures))
try:
    c.encode_per_op_signature(c.PerOpSignature(digest, 0, 1, header.valid_until, (c.ZERO32,), tuple(paths[0])))
except c.CodecError as error:
    assert "nonzero" in str(error)
else:
    raise AssertionError("zero key accepted")
try:
    c.build_merkle_tree([leaves[0], leaves[0]])
except c.CodecError as error:
    assert "repeats" in str(error)
else:
    raise AssertionError("duplicate leaf accepted")
print(json.dumps(batches))
`;
    const result = spawnSync(findPython(), ["-c", script], {
      cwd: REPO_ROOT, input: JSON.stringify({ counts, leaves }), encoding: "utf8",
    });
    assert.equal(result.status, 0, result.error?.message ?? result.stderr);
    const batches = JSON.parse(result.stdout) as Array<{
      root: Hex32; depth: number; paths: Hex32[][]; headerHash: Hex32; publicInputsHash: Hex32; signatures: [Hex, Hex][];
    }>;
    assert.equal(batches.length, counts.length);
    assert.throws(() => hashStarkKeySet([ZERO_WORD]), CommitmentError);
    assert.throws(() => buildStarkMerkleTree([word(1), word(1)]), CommitmentError);
    counts.forEach((opCount, index) => {
      const python = batches[index]!;
      const { root, depth, paths } = buildStarkMerkleTree(leaves.slice(0, opCount));
      assert.deepEqual({ root, depth, paths }, { root: python.root, depth: python.depth, paths: python.paths }, `N=${opCount}`);
      const header = {
        version: 1, chainId: 8453, entryPoint: `0x${"61".repeat(20)}`, aggregator: `0x${"62".repeat(20)}`,
        batchSeq: 7, prevHeaderHash: `0x${"70".repeat(32)}`, opCount, merkleBatchRoot: root,
        validUntil: 1_800_000_000n, programId: `0x${"76".repeat(32)}`, daCommitment: ZERO_WORD,
      } as const;
      const headerHash = hashStarkBatchHeader(header);
      assert.equal(headerHash, python.headerHash);
      assert.equal(hashStarkPublicInputs({ programId: header.programId, header }), python.publicInputsHash);
      assert.equal(python.signatures.length, opCount);
      paths.forEach((path, leafIndex) => {
        const keyIds = leaves.slice(0, 1 + leafIndex % 2);
        const sig = { headerHash, leafIndex, schemeId: 1, validUntil: header.validUntil, keyIds, path };
        const [bare, wrapped] = python.signatures[leafIndex]!;
        assert.equal(encodeStarkPerOpSignature(sig), bare);
        assert.equal(encodeStarkUserOpSignature(prefix, sig), wrapped);
        assert.deepEqual(decodeStarkPerOpSignature(bare), sig);
        assert.deepEqual(decodeStarkPerOpSignature(wrapped, { sigPrefixLength: 60 }), sig);
        assert.throws(() => encodeStarkPerOpSignature({ ...sig, keyIds: [ZERO_WORD] }), CommitmentError);
      });
    });
  });
});
