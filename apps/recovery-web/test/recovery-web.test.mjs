// SPDX-License-Identifier: MIT
// Offline tests: node --test apps/recovery-web/test/recovery-web.test.mjs
//
// Expected values come from files of this repository that the app does not use: the deployment manifests, the SDK and
// contract sources, the shared test vectors, and the recorded Sepolia to Arbitrum Sepolia recovery.
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { describe, test } from "node:test";
import vm from "node:vm";

import glaux from "../app.mjs";

const repoFile = (path) => readFileSync(new URL(`../../../${path}`, import.meta.url), "utf8");
const repoJson = (path) => JSON.parse(repoFile(path));
const appFile = (path) => readFileSync(new URL(`../${path}`, import.meta.url), "utf8");

const manifest = repoJson("deploy/glaux-k1-testnet-candidate.json");
const { origin, lagging } = repoJson("docs/proofs/issue-46/proof.json");
const birthDescriptor = repoJson("docs/proofs/issue-46/birth.json");

const { ZERO32, ENTRY, IMPLEMENTATION, SELECTORS } = glaux;
const ACCOUNT = origin.account;
const BIRTH_C = origin.birth.after.commitment;
const BIRTH = birthDescriptor.birth.segment_bytes;
const BLOCK_1 = "0x" + origin.replace_a.input.slice(10);
const BLOCK_2 = "0x" + origin.replace_b.input.slice(10);
const FINAL_C = origin.replace_b.after.commitment;
// The spend body is the only chain-specific input. Locate it independently of the app's decoder.
const deliveryPrefix = BIRTH_C + "02d1" + BIRTH.slice(2) + "d1f6a4a302" + BLOCK_1.slice(2) + BLOCK_2.slice(2);
const SPEND = SELECTORS["glaux.spend"] + lagging.delivery.input.slice(deliveryPrefix.length);

const code = (expected) => (error) => {
  assert.ok(error instanceof glaux.InputError, `expected an InputError, got ${error?.stack}`);
  assert.equal(error.code, expected, error.message);
  return true;
};
const kind = (expected) => (error) => {
  assert.ok(error instanceof glaux.RpcError, `expected an RpcError, got ${error?.stack}`);
  assert.equal(error.kind, expected, error.message);
  return true;
};

const word = (value) => glaux.uintHex(value, 32);

function stateWord({ commitment = ZERO32, nonce = 0, updateNonce = 0, modePq = false, upgraded = false, anchored = true }) {
  let st = (BigInt(commitment) >> 64n) << 64n;
  st |= BigInt(nonce) | (BigInt(updateNonce) << 40n);
  if (modePq) st |= 1n << 56n;
  if (BigInt(commitment) !== 0n) st |= 1n << 58n;
  if (upgraded) st |= 1n << 59n;
  if (anchored) st |= 1n << 60n;
  return word(st);
}
const anchoredTarget = (options, chainId = 421614) => ({
  chainId,
  anchored: true,
  state: glaux.decodeState(stateWord(options)),
});
const freshTarget = (chainId = 421614) => ({ chainId, anchored: false });

// ------------------------------------------------------------------ mocked JSON-RPC

const reply = (status, body) => ({ status, text: async () => (typeof body === "string" ? body : JSON.stringify(body)) });
const rpcError = (error) => Object.assign(new Error(error.message), { rpc: error });

/** A fetch that answers JSON-RPC from `handler(method, params)` and records every request. */
function mockFetch(handler, requests = []) {
  return async (url, init) => {
    const { id, method, params } = JSON.parse(init.body);
    requests.push({ url, init, method, params });
    try {
      return reply(200, { jsonrpc: "2.0", id, result: await handler(method, params) });
    } catch (error) {
      if (error.rpc) return reply(200, { jsonrpc: "2.0", id, error: error.rpc });
      if (error.status) return reply(error.status, "");
      throw error;
    }
  };
}

const ORIGIN_STEPS = [origin.birth, origin.replace_a, origin.replace_b];
const TOPICS = new Set(glaux.EVENTS.map((event) => event.topic));
const ORIGIN_LOGS = ORIGIN_STEPS.flatMap((step) => step.receipt.logs).filter((log) => TOPICS.has(log.topics[0]));
const ORIGIN_TXS = Object.fromEntries(
  ORIGIN_STEPS.map((step) => [
    step.receipt.transactionHash,
    { hash: step.receipt.transactionHash, to: step.receipt.to, input: step.input },
  ]),
);
const FIRST = 0xbcf376;
const LAST = 0xbcf37e;

/** A small in-memory chain. */
function mockNode({
  chainId = 11155111,
  head = LAST,
  logs = ORIGIN_LOGS,
  txs = ORIGIN_TXS,
  codes = {},
  views = {},
  maxRange = Infinity,
  blockHash = word,
  transactionCount = 0,
} = {}) {
  return (method, params) => {
    switch (method) {
      case "eth_chainId":
        return glaux.quantity(chainId);
      case "eth_getBlockByNumber": {
        const number = params[0] === "latest" ? head : Number(params[0]);
        return { number: glaux.quantity(number), hash: blockHash(number), timestamp: "0x6b292400" };
      }
      case "eth_getLogs": {
        const [{ address, fromBlock, toBlock, topics }] = params;
        const [from, to] = [Number(fromBlock), Number(toBlock)];
        if (to - from + 1 > maxRange) throw rpcError({ code: -32000, message: "block range is too large" });
        return logs.filter(
          (log) =>
            log.address === address &&
            topics[0].includes(log.topics[0]) &&
            Number(log.blockNumber) >= from &&
            Number(log.blockNumber) <= to,
        );
      }
      case "eth_getTransactionByHash":
        return txs[params[0]] ?? null;
      case "eth_getCode":
        return codes[params[0]] ?? "0x";
      case "eth_getBalance":
        return "0x2d79883d2000";
      case "eth_getTransactionCount":
        return glaux.quantity(transactionCount);
      case "eth_call":
        return views[params[0].data] ?? "0x";
      default:
        throw new Error(`unexpected method ${method}`);
    }
  };
}
const rpcFor = (handler, options = {}) =>
  glaux.createRpc("https://rpc.example/", { fetch: mockFetch(handler, options.requests), sleep: async () => {}, ...options });

const accountViews = (state, root = ZERO32) => ({
  [glaux.VIEWS["state()"]]: state,
  [glaux.VIEWS["pqRoot()"]]: root,
  [glaux.VIEWS["initHash()"]]: glaux.INIT_HASH,
  [glaux.VIEWS["isPqMode()"]]: word(0),
  [glaux.VIEWS["module()"]]: "0x" + "00".repeat(96),
});

// ------------------------------------------------------------------ tests

describe("keccak-256", () => {
  test("known answers", () => {
    assert.equal(glaux.keccakText(""), "0xc5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470");
    assert.equal(glaux.keccakText("Glaux"), "0x4b304007268152ef76ee0904839cfd397404ba5b26bba425396e86efc2422fae");
    assert.equal(glaux.keccakText("1"), "0xc89efdaa54c0f20c7adf612882df0950f5a951637e0307cdcb4c672f298b8bc6");
  });
});

describe("parity with v0.6.0", () => {
  test("addresses and code hashes match the deployment manifest", () => {
    assert.deepEqual(glaux.CONTRACTS.map((item) => item.role), ["F", "V", "C", "R", "I", "Entry"]);
    for (const item of glaux.CONTRACTS) assert.equal(item.address, manifest.addresses[item.role], item.role);
    assert.equal(glaux.CHAINS.length, Object.keys(manifest.chains).length);
    for (const chain of glaux.CHAINS) {
      const recorded = manifest.chains[chain.key];
      assert.equal(chain.id, recorded.chain_id);
      assert.equal(glaux.INIT_HASH, recorded.init_hash);
      assert.equal(glaux.NICK, recorded.nick.toLowerCase());
      for (const item of glaux.CONTRACTS) {
        const step = recorded.steps.find(({ role }) => role === item.role);
        assert.equal(item.name, step.contract);
        assert.equal(item.address, step.address);
        assert.equal(item.codeHash, step.runtime_codehash);
      }
      assert.equal(chain.firstBlock, recorded.steps.find(({ role }) => role === "I").block_number);
    }
  });

  test("the per-chain deployment files agree", () => {
    for (const chain of glaux.CHAINS) {
      const file = repoJson(`deploy/chains/${chain.id}.json`);
      for (const item of glaux.CONTRACTS) {
        const key = item.role === "Entry" ? "E" : item.role;
        assert.equal(item.address, file.addresses[key]);
        assert.equal(item.codeHash, file.verified_codehashes[key]);
      }
    }
  });

  test("addresses carry a valid EIP-55 checksum", () => {
    for (const item of glaux.CONTRACTS) assert.equal(glaux.checksumAddress(item.address), item.address);
  });

  test("the preset RPC URLs are the ones the repository uses", () => {
    const networks = repoFile("scripts/testnet/qualify_network.py");
    for (const chain of glaux.CHAINS) assert.ok(networks.includes(`"${chain.key}", ${chain.id}, "${chain.rpc}"`), chain.key);
  });

  test("selectors are the hashes of their names, and the contract defines the same names", () => {
    const source = repoFile("src/lib/GlauxConstants.sol");
    for (const [name, selector] of Object.entries(SELECTORS)) {
      assert.equal(glaux.keccakText(name).slice(0, 10), selector, name);
      assert.ok(source.includes(`bytes4(keccak256("${name}"))`), name);
    }
    for (const table of [glaux.VIEWS, glaux.ERRORS]) {
      for (const [name, selector] of Object.entries(table)) assert.equal(glaux.keccakText(name).slice(0, 10), selector, name);
    }
  });

  test("event topics match the SDK and the contract tests", () => {
    const sdk = repoFile("sdk/src/constants.ts");
    for (const event of glaux.EVENTS) assert.ok(sdk.includes(`hashOf("${event.signature}")`), event.name);
    const topic = (name) => glaux.EVENTS.find((event) => event.name === name).topic;
    const contractTests = repoFile("test/unit/GlauxConstants.t.sol");
    for (const name of ["KeyChanged", "PqChanged", "Configured"]) assert.ok(contractTests.includes(topic(name)), name);
    assert.equal(topic("KeyChanged"), "0xb0beba35ec5d161b44bf88332855fb35f96d195c4d384f00180e9f34f8785662");
    assert.equal(topic("PqChanged"), "0x42a2c873469a7060a20c1fa4598a753a0bb347b69a9f8a87d3550327b6948020");
    assert.equal(topic("Configured"), "0x0fff46dbe6c7ad70b3ef1ce9feef81f054fc477bbc1ce6001feeb21da59027ff");
  });

  test("the descriptor deployment block matches a real descriptor", () => {
    assert.deepEqual({ ...glaux.DEPLOYMENT }, birthDescriptor.deployment);
  });
});

describe("shared vectors", () => {
  test("commitments", () => {
    let count = 0;
    for (const { pre, expected, id } of repoJson("test/vectors/commit/commit-c.json").vectors) {
      assert.equal(glaux.commitC(Number(pre.n), pre.slotHashes, pre.x), expected.value, id);
      count++;
    }
    for (const { pre, expected, id } of repoJson("test/vectors/commit/commit-pqRoot.json").vectors) {
      assert.equal(glaux.pqRoot(Number(pre.pqEpoch), pre.keyIds), expected.value, id);
      count++;
    }
    for (const { pre, expected, id } of repoJson("test/vectors/commit/commit-create2Address.json").vectors) {
      assert.equal(glaux.create2Address(pre.salt, pre.initHash), expected.value, id);
      count++;
    }
    assert.ok(count > 30);
  });

  test("the state word", () => {
    const { vectors } = repoJson("test/vectors/state/state-decode.json");
    for (const { pre, expected, id } of vectors) {
      const state = glaux.decodeState(word(BigInt(pre.st)));
      for (const field of ["modePq", "lock", "rotated", "upgraded", "anchored"]) assert.equal(state[field], expected[field], id);
      for (const field of ["nonce", "updateNonce", "reserved", "commitmentHigh"]) {
        assert.equal(BigInt(state[field]), BigInt(expected[field]), `${id} ${field}`);
      }
    }
    assert.ok(vectors.length > 5);
  });

  const codecVectors = (file, read, check) =>
    test(file, () => {
      const outcomes = { ok: 0, error: 0 };
      for (const { id, calldata, pre, expected } of repoJson(`test/vectors/codec/${file}`).vectors) {
        const reader = new glaux.Reader(glaux.hexToBytes(calldata, { maxBytes: Infinity }), Number(pre.offset));
        outcomes[expected.status]++;
        if (expected.status === "error") {
          assert.throws(() => read(reader), code("bad-encoding"), id);
          continue;
        }
        const value = read(reader);
        assert.equal(reader.p, Number(expected.end), id);
        check?.(value, expected.value, id);
      }
      assert.ok(outcomes.ok > 0 && outcomes.error > 0);
    });

  for (const part of [1, 2]) {
    codecVectors(`codec-birthSegment-${part}.json`, glaux.readBirthSegment, (birth, expected, id) => {
      assert.equal(birth.commitment, expected.opening.c, id);
      assert.equal(birth.pqRoot, expected.opening.pqRoot, id);
      assert.equal(birth.pqProofs.length, expected.pqProofs.length, id);
    });
  }
  codecVectors("codec-updateBlock.json", glaux.readUpdateBlock);
  codecVectors("codec-calls.json", glaux.readCalls);
});

describe("account code", () => {
  test("the clone is the 52-byte glaux variant", () => {
    const runtime = glaux.cloneRuntime(IMPLEMENTATION);
    assert.equal(glaux.hexLength(runtime), 52);
    assert.equal(glaux.cloneInitHash(IMPLEMENTATION), glaux.INIT_HASH);
    assert.deepEqual(glaux.classifyCode(runtime), { kind: "glaux", implementation: IMPLEMENTATION });
  });

  test("a clone of another implementation is not accepted", () => {
    const other = "0x" + "ab".repeat(20);
    assert.deepEqual(glaux.classifyCode(glaux.cloneRuntime(other)), {
      kind: "other-implementation",
      implementation: other,
      release: undefined,
    });
    const [older, release] = Object.entries(glaux.OLDER_IMPLEMENTATIONS)[0];
    assert.equal(glaux.classifyCode(glaux.cloneRuntime(older)).release, release);
  });

  test("the standard 45-byte EIP-1167 proxy is not a glaux clone, even with the right target", () => {
    const proxy = `0x363d3d373d3d3d363d73${IMPLEMENTATION.slice(2)}5af43d82803e903d91602b57fd5bf3`;
    assert.equal(glaux.classifyCode(proxy).kind, "eip1167");
  });

  test("no code, ordinary accounts, delegations and other contracts", () => {
    assert.equal(glaux.classifyCode("0x").kind, "empty");
    assert.equal(glaux.classifyCode("0x", 7).kind, "eoa");
    assert.equal(glaux.classifyCode("0xef0100" + IMPLEMENTATION.slice(2)).kind, "delegated");
    assert.equal(glaux.classifyCode(glaux.cloneRuntime(IMPLEMENTATION) + "00").kind, "other-contract");
    assert.equal(glaux.classifyCode(glaux.cloneRuntime(IMPLEMENTATION).replace("0x36", "0x37")).kind, "other-contract");
  });
});

describe("strict input", () => {
  test("addresses", () => {
    const { address } = glaux.CONTRACTS[0];
    assert.equal(glaux.parseAddress(address), address.toLowerCase());
    assert.equal(glaux.parseAddress(address.toLowerCase()), address.toLowerCase());
    assert.throws(() => glaux.parseAddress(address.replace("A8Aa", "a8Aa")), code("bad-checksum"));
    assert.throws(() => glaux.parseAddress(address.slice(0, -2)), code("bad-length"));
    assert.throws(() => glaux.parseAddress(address.slice(2)), code("not-hex"));
    assert.throws(() => glaux.parseAddress(address.slice(0, -1) + "g"), code("not-hex"));
    assert.throws(() => glaux.parseAddress(undefined), code("not-hex"));
  });

  test("hex", () => {
    assert.equal(glaux.parseHex("0xAB"), "0xab");
    assert.throws(() => glaux.parseHex("0xabc"), code("odd-hex"));
    assert.throws(() => glaux.parseHex("0x12 4"), code("not-hex"));
    assert.throws(() => glaux.parseHex("0x\n0"), code("not-hex"));
    assert.throws(() => glaux.parseHex("0x$(id)0"), code("not-hex"));
    assert.throws(() => glaux.parseHex("0x" + "00".repeat(glaux.MAX_CALLDATA_BYTES + 1)), code("too-long"));
  });

  test("numbers and quantities", () => {
    assert.equal(glaux.parseDecimal("12355425"), 12355425);
    for (const bad of ["", "-1", "1.5", "0x10", "1e3", "01", " 1"]) assert.throws(() => glaux.parseDecimal(bad), code("bad-number"));
    assert.throws(() => glaux.parseDecimal("0", "n", { min: 1 }), code("out-of-range"));
    assert.equal(glaux.parseQuantity("0x0"), 0n);
    for (const bad of ["0x", "0x01", "1", 1, null]) assert.throws(() => glaux.parseQuantity(bad), code("bad-quantity"));
  });

  test("RPC URLs", () => {
    for (const good of ["https://rpc.example/key", "http://localhost:8545", "http://127.0.0.1:8545"]) {
      assert.ok(glaux.parseRpcUrl(good).startsWith(good));
    }
    for (const bad of ["", "rpc.example", "http://rpc.example", "https://user:pw@rpc.example", "javascript:alert(1)", "file:///etc/hosts"]) {
      assert.throws(() => glaux.parseRpcUrl(bad), code("bad-url"), bad);
    }
  });

  test("ether amounts", () => {
    assert.equal(glaux.formatEther(0n), "0");
    assert.equal(glaux.formatEther(1n), "0.000000000000000001");
    assert.equal(glaux.formatEther(1500000000000000000n), "1.5");
  });
});

describe("signed data", () => {
  test("a real birth segment opens to its account", () => {
    const birth = glaux.decodeBirth(BIRTH);
    assert.equal(birth.commitment, BIRTH_C);
    assert.equal(birth.account, ACCOUNT);
    assert.equal(birth.n, 4);
  });

  test("real update blocks replay to the recorded commitments", () => {
    const [first, second] = [BLOCK_1, BLOCK_2].map(glaux.decodeBlock);
    assert.equal(first.before, BIRTH_C);
    assert.equal(first.after.commitment, origin.replace_a.after.commitment);
    assert.equal(second.before, first.after.commitment);
    assert.equal(second.after.commitment, FINAL_C);
  });

  test("truncated, extended or altered bytes are refused", () => {
    for (const decode of [() => glaux.decodeBirth(BIRTH.slice(0, -2)), () => glaux.decodeBirth(BIRTH + "00")]) {
      assert.throws(decode, code("bad-encoding"));
    }
    assert.throws(() => glaux.decodeBlock(BLOCK_1.slice(0, -2)), code("bad-encoding"));
    assert.throws(() => glaux.decodeBlock(BLOCK_1 + "00"), code("bad-encoding"));
    // A changed slot hash no longer matches the key that follows it.
    const flipped = BIRTH.slice(0, 4) + (BIRTH[4] === "0" ? "1" : "0") + BIRTH.slice(5);
    assert.throws(() => glaux.decodeBirth(flipped), code("bad-encoding"));
  });

  // The blocks below reuse real bytes in front and filler where signatures belong. They have valid framing and are
  // not validly signed, which this app neither checks nor claims.
  const real = glaux.decodeBlock(BLOCK_1);
  const salts = glaux.concatHex(real.pqRoot, real.oldSalt, real.newSalt).slice(2);
  const head = BLOCK_1.slice(0, BLOCK_1.indexOf(salts) - 4);
  const build = (op, index, tail) => `${head}${glaux.uintHex(op, 1).slice(2)}${glaux.uintHex(index, 1).slice(2)}${salts}${tail}`;
  const FILLER_64 = "00".repeat(64);
  const pqKey = (byte) => "0x" + byte.repeat(32);
  const pqProof = (index, publicKey) => glaux.uintHex(index, 1).slice(2) + publicKey.slice(2) + "00".repeat(7856);
  const moduleTail = "ab".repeat(20) + "cd".repeat(32) + "ef".repeat(32);

  test("a key that is already in the account cannot be added again", () => {
    const { kind: keyKind, key } = glaux.decodeBirth(BIRTH).curveKeys[real.index === 0 ? 1 : 0];
    assert.notEqual(keyKind, 2);
    const tail = glaux.uintHex(keyKind, 1).slice(2) + key.slice(2) + FILLER_64;
    assert.throws(() => glaux.decodeBlock(build(1, real.index, tail)), code("bad-encoding"));
  });

  test("SET_MODULE keeps the keys and commits to the module", () => {
    const block = glaux.decodeBlock(build(5, 0, moduleTail));
    assert.equal(block.subject, glaux.keccakHex("0x" + moduleTail));
    assert.deepEqual(block.after.slotHashes, block.opening.slotHashes);
    assert.throws(() => glaux.decodeBlock(build(5, 1, moduleTail)), code("bad-encoding"));
  });

  test("INIT_RESERVE moves to PQ epoch 1 and requires matching keys", () => {
    const ids = [glaux.keyId(pqKey("11")), ZERO32, glaux.keyId(pqKey("22")), ZERO32];
    const empty = "00".repeat(4 + 128);
    const tail = (first) => empty + ids.map((id) => id.slice(2)).join("") + pqProof(0, first) + pqProof(2, pqKey("22"));
    const block = glaux.decodeBlock(build(4, 0, tail(pqKey("11"))));
    assert.equal(block.after.pqRoot, glaux.pqRoot(1, ids));
    assert.throws(() => glaux.decodeBlock(build(4, 0, tail(pqKey("33")))), code("bad-encoding"));
  });

  test("a post-quantum birth needs two keys", () => {
    const birth = (keys) => {
      const ids = [0, 1, 2, 3].map((i) => (keys[i] ? glaux.keyId(keys[i]) : ZERO32));
      const proofs = keys.map((key, i) => pqProof(i, key)).join("");
      return `0x0000000001${ids.map((id) => id.slice(2)).join("")}${"00".repeat(32 + 84)}${proofs}`;
    };
    const decoded = glaux.decodeBirth(birth([pqKey("11"), pqKey("22")]));
    assert.equal(decoded.form, "native-pq");
    assert.equal(decoded.account, glaux.create2Address(decoded.commitment));
    assert.throws(() => glaux.decodeBirth(birth([pqKey("11")])), code("bad-encoding"));
    assert.throws(() => glaux.decodeBirth(birth([pqKey("11"), pqKey("11")])), code("bad-encoding"));
  });

  test("SET_MODULE is sent on its own, before updateAndSpend", () => {
    const moduleBlock = glaux.decodeBlock(build(5, 0, moduleTail));
    // The real REPLACE block, re-salted to follow the module block.
    const x = glaux.commitX(real.pqRoot, moduleBlock.newSalt);
    const next =
      BLOCK_1.replace(real.opening.x.slice(2), x.slice(2)).replace(
        salts,
        glaux.concatHex(real.pqRoot, moduleBlock.newSalt, word(7)).slice(2),
      );
    const pack = glaux.parsePackage(JSON.stringify({ birth: BIRTH, blocks: [moduleBlock.hex, next] }));
    const signed = glaux.parseSpend(SPEND);
    const spend = { ...signed, opening: { ...signed.opening, commitment: pack.blocks[1].after.commitment } };
    const { steps } = glaux.planTransactions(pack, freshTarget(), { spend });
    const paths = steps.map((step) => glaux.selectorName(glaux.decodeEntryCalldata(step.data).accountCalldata.slice(0, 10)));
    assert.deepEqual(paths, ["glaux.config", "glaux.updateAndSpend"]);
    assert.deepEqual(steps.map((step) => step.updates), [[1], [2]]);

    const inside = `${SELECTORS["glaux.updateAndSpend"]}01${moduleBlock.hex.slice(2)}${SPEND.slice(10)}`;
    assert.throws(() => glaux.decodeAccountCalldata(inside), code("bad-encoding"));
  });
});

describe("GlauxEntry calldata", () => {
  const blocks = JSON.stringify({ birth: BIRTH, blocks: [BLOCK_1, BLOCK_2] });

  test("reproduces the recorded Arbitrum Sepolia delivery byte for byte", () => {
    assert.ok(lagging.delivery.input.startsWith(deliveryPrefix));
    assert.equal(glaux.decodeAccountCalldata(glaux.decodeEntryCalldata(lagging.delivery.input).accountCalldata).spend.hex, SPEND);
    const pack = glaux.parsePackage(blocks);
    assert.equal(pack.account, lagging.account);
    const plan = glaux.planTransactions(pack, freshTarget(lagging.chainId), { spend: glaux.parseSpend(SPEND) });
    assert.equal(plan.steps.length, 1);
    assert.equal(plan.steps[0].to, ENTRY);
    assert.equal(plan.steps[0].data, lagging.delivery.input);
  });

  test("a birth alone deploys and initialises", () => {
    for (const text of [BIRTH, JSON.stringify(birthDescriptor)]) {
      const { steps } = glaux.planTransactions(glaux.parsePackage(text), freshTarget());
      assert.deepEqual(steps.map((step) => step.data), [origin.birth.input]);
    }
  });

  test("without a spend, each update is one config transaction and only the first carries the birth", () => {
    const { steps } = glaux.planTransactions(glaux.parsePackage(blocks), freshTarget());
    assert.deepEqual(
      steps.map((step) => step.data),
      [
        glaux.concatHex(BIRTH_C, "0x02d1", BIRTH, origin.replace_a.input),
        glaux.concatHex(BIRTH_C, "0x0000", origin.replace_b.input),
      ],
    );
  });

  test("updates the chain already has are skipped", () => {
    const pack = glaux.parsePackage(blocks);
    const behind = glaux.planTransactions(pack, anchoredTarget({ commitment: origin.replace_a.after.commitment, updateNonce: 1 }));
    assert.deepEqual(behind.steps.map((step) => step.updates), [[2]]);
    const current = glaux.planTransactions(pack, anchoredTarget({ commitment: FINAL_C, updateNonce: 2 }));
    assert.deepEqual(current.steps, []);
  });

  test("a chain that disagrees with the history stops the plan", () => {
    const pack = glaux.parsePackage(blocks);
    const plan = (options) => () => glaux.planTransactions(pack, anchoredTarget(options));
    assert.throws(plan({ commitment: FINAL_C, updateNonce: 1 }), code("state-mismatch"));
    assert.throws(plan({ commitment: FINAL_C, updateNonce: 3 }), code("history-behind"));
    assert.throws(plan({ commitment: FINAL_C, updateNonce: 2, modePq: true }), code("wrong-state"));
    assert.throws(plan({ commitment: FINAL_C, updateNonce: 2, upgraded: true }), code("wrong-state"));
  });

  test("a spend signed for an older configuration is refused", () => {
    const stale = glaux.parseSpend(lagging.negative.input);
    assert.throws(() => glaux.planTransactions(glaux.parsePackage(blocks), freshTarget(), { spend: stale }), code("state-mismatch"));
    assert.throws(() => glaux.parseSpend(origin.replace_a.input), code("wrong-selector"));
  });

  test("an expired spend is flagged", () => {
    const pack = glaux.parsePackage(blocks);
    const spend = glaux.parseSpend(SPEND);
    const warnings = (now) => glaux.planTransactions(pack, freshTarget(), { spend, now }).warnings.join(" ");
    assert.match(warnings(spend.validUntil + 1), /expired/);
    assert.doesNotMatch(warnings(spend.validUntil), /expired/);
  });

  test("raw account calldata", () => {
    const raw = (accountCalldata, extra = { birth: BIRTH }) =>
      glaux.parsePackage(JSON.stringify({ ...extra, account_calldata: accountCalldata }));
    const { steps } = glaux.planTransactions(raw(origin.replace_a.input), freshTarget());
    assert.equal(steps[0].data, glaux.concatHex(BIRTH_C, "0x02d1", BIRTH, origin.replace_a.input));
    assert.throws(() => glaux.planTransactions(raw(origin.replace_b.input), freshTarget()), code("state-mismatch"));
    assert.throws(() => raw("0xdeadbeef"), code("unknown-selector"));
    assert.throws(() => raw(SELECTORS["glaux.initialize"] + BIRTH.slice(2)), code("wrong-selector"));
  });

  test("raw classical operations are closed after migration to PQ mode", () => {
    const target = anchoredTarget({ commitment: FINAL_C, updateNonce: 2, modePq: true });
    const combined = glaux.decodeEntryCalldata(lagging.delivery.input).accountCalldata;
    for (const account_calldata of [origin.replace_a.input, SPEND, combined]) {
      const pack = glaux.parsePackage(JSON.stringify({ commitment: BIRTH_C, account_calldata }));
      assert.throws(() => glaux.planTransactions(pack, target), code("wrong-state"));
    }
  });

  test("the birth is required on a chain without the account", () => {
    const pack = glaux.parsePackage(JSON.stringify({ commitment: BIRTH_C, blocks: [BLOCK_1] }));
    assert.throws(() => glaux.planTransactions(pack, freshTarget()), code("missing-birth"));
    assert.equal(glaux.planTransactions(pack, anchoredTarget({ commitment: BIRTH_C })).steps.length, 1);
  });

  test("only the recorded testnets are planned for", () => {
    assert.throws(() => glaux.planTransactions(glaux.parsePackage(BIRTH), freshTarget(1)), code("wrong-chain"));
  });

  test("malformed recovery data", () => {
    const changed = (change) => {
      const copy = structuredClone(birthDescriptor);
      change(copy);
      return () => glaux.parsePackage(JSON.stringify(copy));
    };
    assert.throws(() => glaux.parsePackage(""), code("bad-json"));
    assert.throws(() => glaux.parsePackage("[]"), code("bad-json"));
    assert.throws(() => glaux.parsePackage("{"), code("bad-json"));
    assert.throws(() => glaux.parsePackage(" ".repeat(glaux.MAX_JSON_CHARS) + "{}"), code("too-long"));
    assert.throws(() => glaux.parsePackage('{"private_key":"0x00"}'), code("unknown-field"));
    assert.throws(() => glaux.parsePackage('{"schema":"other"}'), code("unknown-schema"));
    assert.throws(() => glaux.parsePackage(JSON.stringify({ birth: BIRTH, blocks: [BLOCK_2] })), code("broken-history"));
    assert.throws(() => glaux.parsePackage(JSON.stringify({ birth: BIRTH, commitment: FINAL_C })), code("commitment-mismatch"));
    assert.throws(changed((d) => (d.protocol_version = "0.5.0")), code("wrong-version"));
    assert.throws(changed((d) => (d.deployment.entry = IMPLEMENTATION)), code("wrong-deployment"));
    assert.throws(changed((d) => (d.account = IMPLEMENTATION)), code("commitment-mismatch"));
    assert.throws(changed((d) => (d.extra = 1)), code("unknown-field"));
    assert.throws(changed((d) => delete d.updates), code("missing-field"));
    assert.throws(changed((d) => (d.pq_changes = [{}])), code("missing-field"));
    assert.throws(changed((d) => (d.migra = "0x74e58e5c")), code("bad-encoding"));
  });

  test("oversized calldata", () => {
    const half = "0x" + "00".repeat(glaux.MAX_CALLDATA_BYTES - 33);
    assert.throws(() => glaux.encodeEntryCalldata(BIRTH_C, "0x", half), code("too-long"));
    assert.throws(() => glaux.encodeEntryCalldata(BIRTH_C, "0x" + "00".repeat(65536), "0x"), code("too-long"));
  });
});

describe("PQ reserve changes and MIGRA", () => {
  // A synthetic account with a PQ reserve. Framing, key hashes and commitments are real. Signatures are filler: the
  // app checks none, and the account would refuse these.
  const u = (value, bytes) => glaux.uintHex(value, bytes).slice(2);
  const join = (...words) => words.map((value) => value.slice(2)).join("");
  const pqPublic = (byte) => "0x" + byte.repeat(32);
  const reserveIds = (...bytes) => [0, 1, 2, 3].map((i) => (bytes[i] ? glaux.keyId(pqPublic(bytes[i])) : ZERO32));
  const leg = (index, byte) => u(index, 1) + byte.repeat(32) + "00".repeat(7856);
  const curveKey = (byte) => "03" + byte.repeat(20);
  const slotsOf = (keys) => keys.map((byte) => glaux.slotHash(3, "0x" + byte.repeat(20)));
  const FILLER = "00".repeat(64);

  const ROOTS = { 1: reserveIds("11", "22"), 2: reserveIds("11", "33"), 3: reserveIds("44", "33") };
  const root = (epoch) => glaux.pqRoot(epoch, ROOTS[epoch]);
  const KEYS = [["a1", "a2", "a3"], ["a1", "a2", "a4"], ["a1", "a2", "a5"]];
  const SALTS = [ZERO32, word(1), word(2)];
  /** The commitment after `nonce` updates, under the reserve of `epoch`. */
  const commitment = (nonce, epoch) => glaux.commitC(3, slotsOf(KEYS[nonce]), glaux.commitX(root(epoch), SALTS[nonce]));

  const birthSegment =
    "0x03" + join(...slotsOf(KEYS[0])) + u(1, 4) + join(...ROOTS[1], ZERO32) +
    KEYS[0].map((byte) => curveKey(byte) + FILLER).join("") + leg(0, "11") + leg(1, "22");
  const C0 = commitment(0, 1);

  /** A REPLACE of the third key, taking the account from update `nonce - 1` to `nonce`, opened against `epoch`. */
  const update = (nonce, epoch) => {
    const keys = KEYS[nonce - 1];
    const salt = SALTS[nonce - 1];
    return (
      "0x04" + curveKey(keys[0]) + curveKey(keys[1]) + join(slotsOf(keys)[2], glaux.commitX(root(epoch), salt)) +
      FILLER + FILLER + "0102" + join(root(epoch), salt, SALTS[nonce]) + curveKey(KEYS[nonce][2]) + FILLER
    );
  };

  // Certificates as a descriptor stores them: the PqOpening of the old reserve in front.
  const opening = (epoch) => u(epoch, 4) + join(...ROOTS[epoch]);
  const CERTS = {
    2: "0x" + opening(1) + join(...ROOTS[2]) + leg(0, "11") + leg(1, "22") + leg(1, "33"),
    3: "0x" + opening(2) + join(...ROOTS[3]) + leg(0, "11") + leg(1, "33") + leg(0, "44"),
  };
  const change = (epoch, after) => ({
    after_update_nonce: after,
    pq_epoch: epoch,
    key_ids: ROOTS[epoch],
    certificate: CERTS[epoch],
  });

  const MODULE = "0x" + "ab".repeat(20);
  const migraTail = (epoch, legs) =>
    opening(epoch) + "ab".repeat(20) + "cd".repeat(32) + "ef".repeat(32) + legs.map(([i, byte]) => leg(i, byte)).join("");
  const MIGRA_2 = SELECTORS["glaux.migra"] + "00" + migraTail(2, [[0, "11"], [1, "33"]]);
  const MIGRA_3 = SELECTORS["glaux.migra"] + "00" + migraTail(3, [[0, "44"], [1, "33"]]);
  const MIGRA_3_BUNDLED = SELECTORS["glaux.migra"] + "01" + CERTS[3].slice(2) + migraTail(3, [[0, "44"], [1, "33"]]);
  /** Holds every certificate since the birth, so it can run on any copy. */
  const MIGRA_3_FULL =
    SELECTORS["glaux.migra"] + "02" + CERTS[2].slice(2) + CERTS[3].slice(2) + migraTail(3, [[0, "44"], [1, "33"]]);

  /** History: birth, change to epoch 2, update 1, change to epoch 3, update 2. */
  const descriptor = (edit) => {
    const value = {
      schema: glaux.DESCRIPTOR_SCHEMA,
      protocol_version: glaux.PROTOCOL_VERSION,
      account: glaux.create2Address(C0),
      deployment: { ...glaux.DEPLOYMENT },
      birth: { commitment: C0, segment_bytes: birthSegment, anchor: null },
      updates: [
        { update_nonce: 1, op: "REPLACE", block_bytes: update(1, 2), published_on: [] },
        { update_nonce: 2, op: "REPLACE", block_bytes: update(2, 3), published_on: [] },
      ],
      pq_changes: [change(2, 0), change(3, 1)],
      snapshots: [],
    };
    edit?.(value);
    return JSON.stringify(value);
  };
  const pack = (edit) => glaux.parsePackage(descriptor(edit));
  const withMigra = (migra) => pack((d) => (d.migra = migra));

  const config = (nonce, epoch) => SELECTORS["glaux.config"] + update(nonce, epoch).slice(2);
  /** glaux.pqCert with MODE_PQ clear: count 1, then n and slot hashes, the stored opening, the salt, the rest. */
  const pqCert = (epoch, nonce) =>
    "0x34ac886c01" + "03" + join(...slotsOf(KEYS[nonce])) + CERTS[epoch].slice(2, 2 + 264) + join(SALTS[nonce]) +
    CERTS[epoch].slice(2 + 264);
  /** glaux.pqCert under MODE_PQ: the stored certificate as it is. */
  const pqCertInPqMode = (epoch) => "0x34ac886c01" + CERTS[epoch].slice(2);

  const inner = (plan) => plan.steps.map((step) => glaux.decodeEntryCalldata(step.data).accountCalldata);
  const paths = (plan) => inner(plan).map((data) => glaux.selectorName(data.slice(0, 10)));
  const chain = (nonce, epoch, more = {}) => {
    const target = anchoredTarget({ commitment: commitment(nonce, epoch), updateNonce: nonce, ...more });
    return { ...target, state: { ...target.state, pqRoot: root(epoch) } };
  };
  const plan = (data, target = freshTarget()) => glaux.planTransactions(data, target);

  test("the history links through the certificates (Specification §7.7)", () => {
    const data = pack();
    assert.equal(data.account, glaux.create2Address(C0));
    assert.deepEqual(data.blocks.map((block) => block.before), [commitment(0, 2), commitment(1, 3)]);
    assert.equal(data.headCommitment, commitment(2, 3));
    assert.deepEqual(data.reserves.map((reserve) => reserve.pqEpoch), [1, 2, 3]);
  });

  test("a fresh chain gets every change at its place, byte for byte", () => {
    const { steps, account } = plan(pack());
    const birthBytes = glaux.hexLength(birthSegment);
    assert.deepEqual(
      steps.map((step) => step.data),
      [
        "0x" + join(C0) + u(birthBytes, 2) + birthSegment.slice(2) + pqCert(2, 0).slice(2),
        "0x" + join(C0) + "0000" + config(1, 2).slice(2),
        "0x" + join(C0) + "0000" + pqCert(3, 1).slice(2),
        "0x" + join(C0) + "0000" + config(2, 3).slice(2),
      ],
    );
    assert.equal(account, glaux.create2Address(C0));
    assert.deepEqual(steps.map((step) => step.label), [
      "Deploy the account, then PQ reserve change (epoch 2)",
      "apply update 1 (REPLACE)",
      "PQ reserve change (epoch 3)",
      "apply update 2 (REPLACE)",
    ]);
  });

  test("changes and updates a chain already has are skipped", () => {
    assert.deepEqual(inner(plan(pack(), chain(1, 2))), [pqCert(3, 1), config(2, 3)]);
    assert.deepEqual(inner(plan(pack(), chain(1, 3))), [config(2, 3)]);
    assert.deepEqual(plan(pack(), chain(2, 3)).steps, []);
    // The epoch can stand in for the root.
    const target = anchoredTarget({ commitment: commitment(1, 2), updateNonce: 1 });
    const byEpoch = { ...target, state: { ...target.state, pqEpoch: 2 } };
    assert.deepEqual(inner(plan(pack(), byEpoch)), [pqCert(3, 1), config(2, 3)]);
  });

  test("a signed update is reopened when its certificate reached the chain first", () => {
    assert.deepEqual(inner(plan(pack(), chain(0, 3))), [config(1, 3), config(2, 3)]);
  });

  test("MIGRA goes out as soon as the chain holds its first reserve, without the remaining updates", () => {
    const fresh = plan(withMigra(MIGRA_3));
    // The certificates in front of this MIGRA are not part of it, so they still go first, one by one.
    assert.deepEqual(inner(fresh), [pqCert(2, 0), pqCert(3, 0), MIGRA_3]);
    assert.ok(inner(fresh)[2].startsWith("0x74e58e5c00"));
    assert.equal(fresh.steps[2].label, "Activate post-quantum mode (MIGRA)");
    assert.equal(fresh.pending, 0);
    assert.match(fresh.warnings.join(" "), /permanent/);
    assert.match(fresh.warnings.join(" "), /2 classical update\(s\) in this data are left out/);
    assert.ok(fresh.warnings.join(" ").includes(glaux.checksumAddress(MODULE)));
    assert.deepEqual(inner(plan(withMigra(MIGRA_3), chain(1, 3))), [MIGRA_3]);
    const current = plan(withMigra(MIGRA_3), chain(2, 3));
    assert.deepEqual(inner(current), [MIGRA_3]);
    assert.doesNotMatch(current.warnings.join(" "), /left out/);
  });

  test("a chain without the account gets the birth and MIGRA in one transaction", () => {
    const fresh = plan(withMigra(MIGRA_3_FULL));
    const birthBytes = glaux.hexLength(birthSegment);
    assert.deepEqual(
      fresh.steps.map((step) => step.data),
      ["0x" + join(C0) + u(birthBytes, 2) + birthSegment.slice(2) + MIGRA_3_FULL.slice(2)],
    );
    assert.equal(fresh.steps[0].label, "Deploy the account, then Activate post-quantum mode (MIGRA)");
    assert.deepEqual(fresh.steps[0].updates, []);
    assert.match(fresh.warnings.join(" "), /2 classical update\(s\) in this data are left out/);
  });

  test("an existing copy gets the certificates it lacks inside MIGRA", () => {
    const data = withMigra(MIGRA_3_FULL);
    assert.deepEqual(inner(plan(data, chain(0, 1))), [MIGRA_3_FULL]);
    assert.deepEqual(inner(plan(data, chain(0, 2))), [MIGRA_3_BUNDLED]);
    assert.deepEqual(inner(plan(data, chain(1, 2))), [MIGRA_3_BUNDLED]);
    assert.deepEqual(inner(plan(data, chain(1, 3))), [MIGRA_3]);
    // Only a certificate in front of the first one inside MIGRA is sent on its own.
    assert.deepEqual(inner(plan(withMigra(MIGRA_3_BUNDLED))), [pqCert(2, 0), MIGRA_3_BUNDLED]);
    assert.deepEqual(inner(plan(withMigra(MIGRA_3_BUNDLED), chain(1, 2))), [MIGRA_3_BUNDLED]);
  });

  test("certificates that the descriptor holds only inside MIGRA are enough", () => {
    const data = pack((d) => {
      d.migra = MIGRA_3_FULL;
      for (const item of d.pq_changes) delete item.certificate;
    });
    assert.deepEqual(inner(plan(data)), [MIGRA_3_FULL]);
    assert.deepEqual(inner(plan(data, chain(1, 2))), [MIGRA_3_BUNDLED]);
    assert.deepEqual(inner(plan(data, chain(1, 2, { modePq: true }))), [pqCertInPqMode(3)]);
    // One that is in neither place is still missing.
    const partial = pack((d) => {
      d.migra = MIGRA_3_BUNDLED;
      for (const item of d.pq_changes) delete item.certificate;
    });
    assert.throws(() => plan(partial), code("missing-certificate"));
    assert.deepEqual(inner(plan(partial, chain(0, 2))), [MIGRA_3_BUNDLED]);
  });

  test("INIT_RESERVE updates still go before MIGRA", () => {
    // Born without a PQ reserve. Update 1 installs the reserve of epoch 1, update 2 replaces a key.
    const noIds = [ZERO32, ZERO32, ZERO32, ZERO32];
    const before = glaux.commitX(ZERO32, ZERO32);
    const birth =
      "0x03" + join(...slotsOf(KEYS[0])) + u(0, 4) + join(...noIds, ZERO32) +
      KEYS[0].map((byte) => curveKey(byte) + FILLER).join("");
    const block = (x, op, fields) =>
      "0x04" + curveKey(KEYS[0][0]) + curveKey(KEYS[0][1]) + join(slotsOf(KEYS[0])[2], x) + FILLER + FILLER + op + fields;
    const init = block(
      before,
      "0400",
      join(ZERO32, ZERO32, word(1)) + u(0, 4) + join(...noIds, ...ROOTS[1]) + leg(0, "11") + leg(1, "22"),
    );
    const replace = block(
      glaux.commitX(root(1), word(1)),
      "0102",
      join(root(1), word(1), word(2)) + curveKey(KEYS[1][2]) + FILLER,
    );
    const migra = SELECTORS["glaux.migra"] + "00" + migraTail(1, [[0, "11"], [1, "22"]]);
    const { account, commitment: c } = glaux.decodeBirth(birth);
    const data = pack((d) => {
      Object.assign(d, { account, birth: { commitment: c, segment_bytes: birth, anchor: null }, pq_changes: [], migra });
      d.updates = [
        { update_nonce: 1, op: "INIT_RESERVE", block_bytes: init, published_on: [] },
        { update_nonce: 2, op: "REPLACE", block_bytes: replace, published_on: [] },
      ];
    });
    assert.deepEqual(inner(plan(data)), [SELECTORS["glaux.config"] + init.slice(2), migra]);
    assert.match(plan(data).warnings.join(" "), /1 classical update\(s\) in this data are left out/);
  });

  test("a MIGRA payload above the size limit is split", (t) => {
    const data = withMigra(MIGRA_3_FULL);
    const limit = glaux.MAX_CALLDATA_BYTES;
    t.after(() => (glaux.MAX_CALLDATA_BYTES = limit));
    // Room for MIGRA with both certificates, but not next to the birth.
    glaux.MAX_CALLDATA_BYTES = 34 + glaux.hexLength(MIGRA_3_FULL);
    const separate = plan(data);
    assert.deepEqual(inner(separate), ["0x", MIGRA_3_FULL]);
    assert.equal(separate.steps[0].label, "Deploy and initialise the account");
    assert.match(separate.warnings.join(" "), /does not fit in one transaction/);
    assert.deepEqual(inner(plan(data, chain(0, 1))), [MIGRA_3_FULL]);
    // Room for one certificate only.
    glaux.MAX_CALLDATA_BYTES = 34 + glaux.hexLength(MIGRA_3_BUNDLED);
    assert.deepEqual(inner(plan(data, chain(0, 1))), [pqCert(2, 0), MIGRA_3_BUNDLED]);
  });

  test("changes signed after the MIGRA reserve follow it, in the PQ mode form", () => {
    assert.deepEqual(inner(plan(withMigra(MIGRA_2))), [pqCert(2, 0), MIGRA_2, pqCertInPqMode(3)]);
    assert.throws(() => plan(withMigra(MIGRA_2), chain(1, 3)), code("stale-migra"));
  });

  test("a chain already in PQ mode takes only the missing changes", () => {
    const done = plan(withMigra(MIGRA_3), chain(2, 3, { modePq: true }));
    assert.deepEqual(done.steps, []);
    assert.deepEqual(done.warnings, []);
    const behind = plan(withMigra(MIGRA_3), chain(1, 2, { modePq: true }));
    assert.deepEqual(inner(behind), [pqCertInPqMode(3)]);
    assert.match(behind.warnings.join(" "), /1 classical update/);
    assert.deepEqual(inner(plan(pack(), chain(1, 2, { modePq: true }))), [pqCertInPqMode(3)]);
  });

  test("raw MIGRA is refused once the account is in PQ mode", () => {
    const raw = glaux.parsePackage(JSON.stringify({ commitment: C0, account_calldata: MIGRA_3 }));
    assert.deepEqual(inner(plan(raw, chain(2, 3))), [MIGRA_3]);
    assert.throws(() => plan(raw, chain(2, 3, { modePq: true })), code("wrong-state"));
  });

  test("a spend goes with the updates after the last change, never with a migration", () => {
    const signed = glaux.parseSpend(SPEND);
    const spend = { ...signed, opening: { ...signed.opening, commitment: commitment(2, 3) } };
    const result = glaux.planTransactions(pack(), freshTarget(), { spend });
    assert.deepEqual(paths(result), ["glaux.pqCert", "glaux.config", "glaux.pqCert", "glaux.updateAndSpend"]);
    assert.deepEqual(result.steps.map((step) => step.updates), [[], [1], [], [2]]);
    assert.throws(() => glaux.planTransactions(withMigra(MIGRA_3), freshTarget(), { spend }), code("wrong-state"));
    assert.throws(() => glaux.planTransactions(pack(), chain(2, 3, { modePq: true }), { spend }), code("wrong-state"));
  });

  test("a certificate is needed only while the change is pending", () => {
    const data = pack((d) => delete d.pq_changes[0].certificate);
    assert.throws(() => plan(data), code("missing-certificate"));
    assert.deepEqual(inner(plan(data, chain(1, 2))), [pqCert(3, 1), config(2, 3)]);
    assert.throws(() => pack((d) => (d.pq_changes[0].certificate = "0x")), code("missing-certificate"));
  });

  test("changes out of order are refused", () => {
    const broken = [
      (d) => d.pq_changes.reverse(),
      (d) => (d.pq_changes[1].after_update_nonce = 3),
      (d) => (d.pq_changes[0].after_update_nonce = -1),
      (d) => (d.pq_changes[0].after_update_nonce = "0"),
      (d) => (d.pq_changes[0].pq_epoch = 3),
      (d) => (d.pq_changes[1].pq_epoch = 2),
      (d) => (d.pq_changes[0].pq_epoch = 0),
      (d) => (d.pq_changes[0].key_ids = reserveIds("11")),
    ];
    for (const edit of broken) assert.throws(() => pack(edit), code("broken-history"), String(edit));
  });

  test("a block that ignores a certificate no longer links", () => {
    // Signed for the root before the change, so its commitment is stale.
    assert.throws(() => pack((d) => (d.updates[0].block_bytes = update(1, 1))), code("broken-history"));
    assert.throws(() => pack((d) => (d.updates[1].block_bytes = update(2, 2))), code("broken-history"));
    assert.throws(() => pack((d) => delete d.pq_changes), code("broken-history"));
  });

  test("certificates that do not fit their change are refused", () => {
    const cert = (value) => () => pack((d) => (d.pq_changes[0].certificate = value));
    assert.throws(cert(CERTS[3]), code("certificate-mismatch"));
    assert.throws(cert(CERTS[2].slice(0, -2)), code("bad-encoding"));
    assert.throws(cert(CERTS[2] + "00"), code("bad-encoding"));
    assert.throws(() => pack((d) => (d.pq_changes[0].key_ids = reserveIds("11", "55"))), code("certificate-mismatch"));
  });

  test("a chain that disagrees with the reserve history stops the plan", () => {
    const stale = chain(1, 2);
    const stopped = (state) => () => plan(pack(), { ...stale, state: { ...stale.state, ...state } });
    assert.throws(stopped({ pqRoot: root(3) }), code("state-mismatch"));
    assert.throws(stopped({ pqRoot: word(9) }), code("state-mismatch"));
    assert.throws(stopped({ pqRoot: undefined }), code("missing-pq-state"));
    assert.throws(stopped({ pqEpoch: 3 }), code("state-mismatch"));
  });

  test("malformed or foreign MIGRA payloads are refused", () => {
    const refused = (migra, expected) => assert.throws(() => withMigra(migra), code(expected), String(migra).slice(0, 20));
    refused("0x74e58e5c", "bad-encoding");
    refused(MIGRA_3.slice(0, -2), "bad-encoding");
    refused(MIGRA_3 + "00", "bad-encoding");
    refused("0xdeadbeef" + MIGRA_3.slice(10), "wrong-selector");
    refused("0x74e58e5czz", "not-hex");
    refused(MIGRA_3.toUpperCase().replace("0X", "0x"), "not-hex");
    refused({ module: MODULE }, "not-hex");
    refused(null, "not-hex");
    refused(SELECTORS["glaux.migra"] + "00" + migraTail(3, [[0, "11"], [1, "33"]]), "migra-mismatch");
    refused(SELECTORS["glaux.migra"] + "00" + migraTail(3, [[1, "33"], [0, "44"]]), "migra-mismatch");
    assert.throws(() => pack((d) => Object.assign(d, { migra: MIGRA_3, pq_changes: [], updates: [] })), code("migra-mismatch"));
  });

  test("a post-quantum birth takes certificates in the PQ mode form", () => {
    const born = `0x00${u(1, 4)}${join(...ROOTS[1])}${"00".repeat(32 + 84)}${leg(0, "11")}${leg(1, "22")}`;
    const decoded = glaux.decodeBirth(born);
    const data = (more) =>
      descriptor((d) => {
        d.account = decoded.account;
        d.birth = { commitment: decoded.commitment, segment_bytes: born, anchor: null };
        d.updates = [];
        d.pq_changes = [change(2, 0)];
        Object.assign(d, more);
      });
    const native = glaux.parsePackage(data());
    assert.deepEqual(inner(plan(native)), [pqCertInPqMode(2)]);
    const initialized = anchoredTarget({ modePq: true });
    const target = { ...initialized, state: { ...initialized.state, pqRoot: root(1) } };
    assert.deepEqual(inner(plan(native, target)), [pqCertInPqMode(2)]);
    assert.throws(() => plan(native, { ...target, state: { ...target.state, pqEpoch: 2 } }), code("state-mismatch"));
    assert.throws(() => glaux.planTransactions(native, freshTarget(), { spend: glaux.parseSpend(SPEND) }), code("wrong-state"));
    const raw = glaux.parsePackage(JSON.stringify({ birth: born, account_calldata: MIGRA_2 }));
    assert.throws(() => plan(raw), code("wrong-state"));
    assert.throws(() => glaux.parsePackage(data({ migra: MIGRA_2 })), code("migra-mismatch"));
  });

  test("the probed pqRoot() reaches the planner", async () => {
    const data = pack();
    const views = accountViews(stateWord({ commitment: commitment(1, 2), updateNonce: 1 }), root(2));
    const node = mockNode({ codes: { [data.account]: glaux.cloneRuntime(IMPLEMENTATION), [IMPLEMENTATION]: "0x6000" }, views });
    const probe = await glaux.probeAccount(rpcFor(node), { address: data.account });
    assert.deepEqual(inner(plan(data, glaux.targetFromProbe({ ...probe, checks: [] }))), [pqCert(3, 1), config(2, 3)]);
  });

  test("an unavailable module does not block base recovery on a migrated copy", async () => {
    const data = withMigra(MIGRA_2);
    const views = accountViews(stateWord({ commitment: commitment(1, 2), updateNonce: 1, modePq: true }), root(2));
    views[glaux.VIEWS["isPqMode()"]] = word(1);
    views[glaux.VIEWS["module()"]] = "0x" + "00".repeat(12) + MODULE.slice(2) + join(word(1), word(2));
    const node = mockNode({ codes: { [data.account]: glaux.cloneRuntime(IMPLEMENTATION), [IMPLEMENTATION]: "0x6000" }, views });
    const probe = await glaux.probeAccount(rpcFor(node), { address: data.account });
    assert.throws(() => glaux.targetFromProbe(probe, data), code("wrong-state"));

    // The test RPC returns placeholder implementation code. Substitute a successful pin check for this copy.
    const verified = { ...probe, checks: [{ ...probe.checks[0], ok: true }, ...probe.checks.slice(1)] };
    assert.equal(verified.checks.at(-1).ok, false);
    assert.throws(() => glaux.targetFromProbe(verified), code("wrong-state"));
    assert.deepEqual(inner(plan(data, glaux.targetFromProbe(verified, data))), [pqCertInPqMode(3)]);
  });

  test("an unavailable module does not block classical updates, but still blocks a spend", async () => {
    const data = glaux.parsePackage(JSON.stringify({ birth: BIRTH, blocks: [BLOCK_1, BLOCK_2] }));
    const first = origin.replace_a.after.commitment;
    const views = accountViews(stateWord({ commitment: first, updateNonce: 1 }));
    views[glaux.VIEWS["module()"]] = "0x" + "00".repeat(12) + MODULE.slice(2) + join(word(1), word(2));
    const node = mockNode({ codes: { [data.account]: glaux.cloneRuntime(IMPLEMENTATION), [IMPLEMENTATION]: "0x6000" }, views });
    const probe = await glaux.probeAccount(rpcFor(node), { address: data.account });
    // As above: only the check of the module itself is left failing.
    const verified = { ...probe, checks: [{ ...probe.checks[0], ok: true }, ...probe.checks.slice(1)] };
    assert.deepEqual(verified.checks.filter((check) => !check.ok).map((check) => check.moduleOnly), [true]);

    const updates = plan(data, glaux.targetFromProbe(verified, data));
    assert.deepEqual(inner(updates), [origin.replace_b.input]);
    const raw = (account_calldata) => glaux.parsePackage(JSON.stringify({ commitment: BIRTH_C, account_calldata }));
    const config = raw(origin.replace_b.input);
    assert.deepEqual(inner(plan(config, glaux.targetFromProbe(verified, config))), [origin.replace_b.input]);

    const spend = glaux.parseSpend(SPEND);
    assert.throws(() => glaux.targetFromProbe(verified, data, { spend }), code("wrong-state"));
    assert.throws(() => glaux.targetFromProbe(verified, raw(SPEND)), code("wrong-state"));
    // A failed check of the account itself still stops the plan.
    assert.throws(() => glaux.targetFromProbe(probe, data), code("wrong-state"));
  });

  test("certificate and MIGRA framing agrees with the shared codec vectors", () => {
    const outcomes = { ok: 0, error: 0 };
    for (const part of [1, 2]) {
      for (const { id, calldata, pre, expected } of repoJson(`test/vectors/codec/codec-operation-${part}.json`).vectors) {
        if (!/^codec-operation\/(?:pqproof\/)?(?:pq-cert|migra)\//.test(id) || id.includes("/selector/")) continue;
        const read = () => {
          const reader = new glaux.Reader(glaux.hexToBytes(calldata, { maxBytes: Infinity }), 4);
          if (calldata.startsWith(SELECTORS["glaux.migra"])) {
            glaux.readMigra(reader);
          } else {
            const count = reader.uint(1, "certificate count");
            if (count < 1 || count > 4) glaux.fail("bad-encoding", "certificate count");
            for (let i = 0; i < count; i++) glaux.readCertificate(reader, !pre.modePq);
          }
          reader.finish("operation");
        };
        outcomes[expected.status]++;
        if (expected.status === "ok") assert.doesNotThrow(read, id);
        else assert.throws(read, code("bad-encoding"), id);
      }
    }
    assert.ok(outcomes.ok > 5 && outcomes.error > 5);
  });
});

describe("cast command", () => {
  test("has a fixed shape", () => {
    assert.equal(
      glaux.formatCastSend({ chainId: 421614, data: "0xAB12" }),
      [
        "cast send 0x1338667649bBfb818ee6d9F938CF34C3f722b79f \\",
        "  --data 0xab12 \\",
        "  --chain 421614 \\",
        '  --account "$PAYER" \\',
        '  --rpc-url "$RPC_URL"',
      ].join("\n"),
    );
  });

  test("refuses anything a shell could interpret", () => {
    for (const data of ["0xab; rm -rf ~", "0x$(id)", "0x`id`0", "0xab\n00", "0x", '0xab"', "ab"]) {
      assert.throws(() => glaux.formatCastSend({ chainId: 421614, data }), glaux.InputError, data);
    }
    for (const chainId of ["1; id", "0x1", 0, -1, 1.5, NaN, undefined]) {
      assert.throws(() => glaux.formatCastSend({ chainId, data: "0xab" }), glaux.InputError, String(chainId));
    }
  });
});

describe("RPC client", () => {
  test("reads only, without cookies, referrer or redirects", async () => {
    const requests = [];
    const rpc = rpcFor(mockNode(), { requests });
    assert.equal(await rpc.call("eth_chainId"), "0xaa36a7");
    const { init } = requests[0];
    assert.equal(init.credentials, "omit");
    assert.equal(init.referrerPolicy, "no-referrer");
    assert.equal(init.redirect, "error");
    for (const method of ["eth_sendRawTransaction", "eth_sendTransaction", "eth_sign", "personal_sign"]) {
      await assert.rejects(rpc.call(method, ["0x"]), code("method-refused"));
    }
    assert.equal(requests.length, 1);
  });

  test("retries when rate limited, then gives up", async () => {
    const delays = [];
    let failures = 2;
    const handler = () => {
      if (failures-- > 0) throw Object.assign(new Error("busy"), { status: 429 });
      return "0x1";
    };
    const sleep = async (ms) => delays.push(ms);
    assert.equal(await rpcFor(handler, { sleep }).call("eth_chainId"), "0x1");
    assert.deepEqual(delays, [500, 1000]);
    failures = Infinity;
    await assert.rejects(rpcFor(handler, { sleep }).call("eth_chainId"), kind("rate-limit"));
  });

  test("reports broken answers", async () => {
    const client = (fetch) => glaux.createRpc("https://rpc.example/", { fetch });
    await assert.rejects(client(async () => reply(500, "oops")).call("eth_chainId"), kind("http"));
    await assert.rejects(client(async () => reply(200, "<html>")).call("eth_chainId"), kind("shape"));
    await assert.rejects(client(async () => reply(200, { id: 999, result: "0x1" })).call("eth_chainId"), kind("shape"));
    await assert.rejects(
      client(async () => {
        throw new TypeError("Failed to fetch");
      }).call("eth_chainId"),
      kind("network"),
    );
    const hang = (_, { signal }) =>
      new Promise((_, reject) => signal.addEventListener("abort", () => reject(new Error("aborted"))));
    await assert.rejects(glaux.createRpc("https://rpc.example/", { fetch: hang, timeoutMs: 5 }).call("eth_chainId"), kind("timeout"));
    const controller = new AbortController();
    const pending = client(hang).call("eth_chainId", [], { signal: controller.signal });
    controller.abort();
    await assert.rejects(pending, kind("aborted"));
  });
});

describe("account probe", () => {
  const address = ACCOUNT;

  test("reads the state of a glaux account", async () => {
    const node = mockNode({
      codes: { [ACCOUNT]: glaux.cloneRuntime(IMPLEMENTATION), [IMPLEMENTATION]: "0x6000" },
      views: accountViews(stateWord({ commitment: FINAL_C, nonce: 2, updateNonce: 2 })),
    });
    const probe = await glaux.probeAccount(rpcFor(node), { address, expectedChainId: 11155111 });
    assert.equal(probe.code.kind, "glaux");
    assert.equal(probe.balance, 0x2d79883d2000n);
    assert.equal(probe.anchored, true);
    assert.equal(probe.state.nonce, 2);
    assert.equal(probe.state.updateNonce, 2);
    assert.equal(probe.state.modePq, false);
    assert.equal(probe.module.address, glaux.ZERO_ADDRESS);
    assert.ok(glaux.commitmentMatches(FINAL_C, probe.state));
    // The mocked implementation code is wrong on purpose: that check alone must fail.
    assert.deepEqual(probe.checks.map(({ ok }) => ok), [false, true, true]);
  });

  test("stops at the code for anything else", async () => {
    const empty = await glaux.probeAccount(rpcFor(mockNode()), { address });
    assert.equal(empty.code.kind, "empty");
    assert.equal(empty.state, undefined);
    const eoa = await glaux.probeAccount(rpcFor(mockNode({ transactionCount: 3 })), { address });
    assert.equal(eoa.code.kind, "eoa");
  });

  test("refuses the wrong chain and malformed answers", async () => {
    await assert.rejects(glaux.probeAccount(rpcFor(mockNode()), { address, expectedChainId: 84532 }), code("chain-mismatch"));
    const node = mockNode({
      codes: { [ACCOUNT]: glaux.cloneRuntime(IMPLEMENTATION) },
      views: { ...accountViews(stateWord({})), [glaux.VIEWS["state()"]]: "0x01" },
    });
    await assert.rejects(glaux.probeAccount(rpcFor(node), { address }), code("bad-length"));
  });
});

describe("log scanner", () => {
  const range = { address: ACCOUNT, fromBlock: FIRST, toBlock: LAST };
  const handled = (node, requests) => rpcFor(node, { requests });
  const ranges = (requests) =>
    requests
      .filter(({ method }) => method === "eth_getLogs")
      .map(({ params }) => [Number(params[0].fromBlock), Number(params[0].toBlock)]);

  test("covers every block once, in bounded requests", async () => {
    const requests = [];
    const scan = await glaux.scanLogs(handled(mockNode(), requests), { ...range, chunkSize: 4 });
    assert.deepEqual(ranges(requests), [
      [FIRST, FIRST + 3],
      [FIRST + 4, FIRST + 7],
      [FIRST + 8, LAST],
    ]);
    assert.deepEqual(scan.events.map(({ name }) => name), ["Configured", "KeyChanged", "KeyChanged"]);
    const { params } = requests.find(({ method }) => method === "eth_getLogs");
    assert.deepEqual(params[0].topics, [glaux.EVENTS.map((event) => event.topic)]);
  });

  test("halves the range when the RPC refuses it, without skipping blocks", async () => {
    const requests = [];
    const scan = await glaux.scanLogs(handled(mockNode({ maxRange: 3 }), requests), { ...range, chunkSize: 10000 });
    assert.equal(scan.events.length, 3);
    const accepted = ranges(requests).filter(([from, to]) => to - from + 1 <= 3);
    let next = FIRST;
    for (const [from, to] of accepted) {
      assert.equal(from, next);
      next = to + 1;
    }
    assert.equal(next, LAST + 1);
  });

  test("an empty range is a valid result", async () => {
    const scan = await glaux.scanLogs(handled(mockNode({ logs: [] })), range);
    assert.deepEqual(scan.events, []);
  });

  test("other RPC errors stop the scan", async () => {
    const node = mockNode();
    const failing = (method, params) => {
      if (method === "eth_getLogs") throw rpcError({ code: -32603, message: "internal error" });
      return node(method, params);
    };
    await assert.rejects(glaux.scanLogs(handled(failing), range), kind("rpc"));
    await assert.rejects(glaux.scanLogs(handled(mockNode()), { ...range, chunkSize: 1, maxRequests: 3 }), code("too-many-requests"));
    await assert.rejects(glaux.scanLogs(handled(mockNode()), { ...range, toBlock: LAST + 1 }), code("bad-range"));
    await assert.rejects(glaux.scanLogs(handled(mockNode()), { ...range, fromBlock: LAST, toBlock: FIRST }), code("bad-range"));
  });

  test("a chain reorganisation during the scan is an error", async () => {
    let calls = 0;
    const node = mockNode({ blockHash: (number) => word(number + calls++) });
    await assert.rejects(glaux.scanLogs(handled(node), range), kind("shape"));
  });

  test("logs that do not answer the question are refused", async () => {
    const [log] = ORIGIN_LOGS;
    const answers = {
      "another address": { address: IMPLEMENTATION },
      "outside the range": { blockNumber: "0x1" },
      "removed": { removed: true },
      "extra topic": { topics: [log.topics[0], ZERO32] },
      "unknown topic": { topics: [ZERO32] },
    };
    for (const [name, change] of Object.entries(answers)) {
      const node = mockNode();
      const lying = (method, params) => (method === "eth_getLogs" ? [{ ...log, ...change }] : node(method, params));
      await assert.rejects(glaux.scanLogs(handled(lying), range), kind("shape"), name);
    }
    assert.throws(() => glaux.decodeEvent(log.topics[0], log.data + "00".repeat(32)), code("bad-length"));
    assert.throws(() => glaux.decodeEvent(log.topics[0], "0x" + "ff".repeat(32 * 11)), kind("shape"));
  });
});

describe("history bundle", () => {
  const options = { address: ACCOUNT, fromBlock: FIRST, expectedChainId: 11155111 };
  const views = accountViews(stateWord({ commitment: FINAL_C, nonce: 1, updateNonce: 2 }));

  test("rebuilds the recorded Sepolia history and carries it to Arbitrum Sepolia", async () => {
    const bundle = await glaux.scanHistory(rpcFor(mockNode({ views })), options);
    assert.deepEqual(bundle.notes, []);
    assert.equal(bundle.complete, true);
    assert.equal(bundle.birth.segment_bytes, BIRTH);
    assert.deepEqual(bundle.updates.map((update) => update.block_bytes), [BLOCK_1, BLOCK_2]);
    assert.deepEqual(Object.keys(bundle.descriptor).sort(), Object.keys(birthDescriptor).sort());

    const pack = glaux.parsePackage(JSON.stringify(bundle));
    const { steps } = glaux.planTransactions(pack, freshTarget(), { spend: glaux.parseSpend(SPEND) });
    assert.equal(steps[0].data, lagging.delivery.input);
  });

  test("a later publishConfig repeats Configured without replacing the birth", async () => {
    const hash = word(7);
    const published = { ...ORIGIN_LOGS[0], logIndex: "0xef", transactionHash: hash };
    const opening = BIRTH.slice(2, 2 + 2 * (1 + 4 * 32 + 4 + 4 * 32 + 32));
    const publication = { hash, to: ACCOUNT, input: SELECTORS["glaux.publishConfig"] + opening };
    const txs = { ...ORIGIN_TXS, [hash]: publication };
    const scan = (logs) => glaux.scanHistory(rpcFor(mockNode({ views, logs, txs })), options);
    const bundle = await scan([...ORIGIN_LOGS, published]);
    assert.deepEqual(bundle.notes, []);
    assert.equal(bundle.descriptor.birth.anchor.tx_hash, origin.birth.receipt.transactionHash);
    assert.equal(bundle.events.length, 4);
    assert.equal((await scan([published, ...ORIGIN_LOGS.slice(1)])).complete, false);
  });

  test("the final state can contradict a replay even with the same classical commitment", async () => {
    for (const [flags, root] of [[{ upgraded: true }, ZERO32], [{ modePq: true }, word(1)], [{}, word(1)]]) {
      const state = stateWord({ commitment: FINAL_C, updateNonce: 2, ...flags });
      const bundle = await glaux.scanHistory(rpcFor(mockNode({ views: accountViews(state, root) })), options);
      assert.equal(bundle.complete, false);
      assert.equal(bundle.descriptor, null);
      assert.ok(bundle.notes.length);
    }
  });

  test("says so when something is missing", async () => {
    const incomplete = async (node, pattern) => {
      const bundle = await glaux.scanHistory(rpcFor(node), options);
      assert.equal(bundle.complete, false);
      assert.equal(bundle.descriptor, null);
      assert.match(bundle.notes.join("\n"), pattern);
      assert.throws(() => glaux.parsePackage(JSON.stringify(bundle)), code("incomplete-history"));
    };
    await incomplete(mockNode({ views, logs: ORIGIN_LOGS.slice(1) }), /birth segment was not found/);
    await incomplete(mockNode({ views, logs: ORIGIN_LOGS.slice(0, 2) }), /at update 2, but 1 signed updates/);
    await incomplete(mockNode({ views, logs: [] }), /birth segment was not found/);
    await incomplete(mockNode({ views: {} }), /state\(\) could not be read/);
    const wrong = accountViews(stateWord({ commitment: BIRTH_C, updateNonce: 2 }));
    await incomplete(mockNode({ views: wrong }), /another configuration/);
    const hash = origin.replace_b.receipt.transactionHash;
    const indirect = { ...ORIGIN_TXS, [hash]: { ...ORIGIN_TXS[hash], to: "0x" + "ca".repeat(20) } };
    await incomplete(mockNode({ views, txs: indirect }), /another contract/);
  });
});

describe("deployment check", () => {
  test("compares runtime code with the pins", async () => {
    const verifier = manifest.steps.find(({ role }) => role === "V");
    const { runtime_bytes: size } = manifest.chains["ethereum-sepolia"].steps.find(({ role }) => role === "V");
    const runtime = "0x" + verifier.calldata.slice(-2 * size);
    const codes = { [verifier.address.toLowerCase()]: runtime, [ENTRY]: "0x6000" };
    const result = await glaux.verifyDeployment(rpcFor(mockNode({ codes })), { expectedChainId: 11155111 });
    assert.equal(result.ok, false);
    assert.equal(result.recorded, true);
    assert.deepEqual(Object.fromEntries(result.rows.map(({ role, status }) => [role, status])), {
      F: "missing",
      V: "match",
      C: "missing",
      R: "missing",
      I: "missing",
      Entry: "mismatch",
    });
    await assert.rejects(glaux.verifyDeployment(rpcFor(mockNode()), { expectedChainId: 84532 }), code("chain-mismatch"));
  });
});

describe("dry run and wallet", () => {
  const step = { chainId: 421614, data: lagging.delivery.input };
  // The deployment input ends with the runtime template and one ABI word for the constructor.
  // The constructor fills two PUSH32 operands with INIT_HASH and IMPL, in that order.
  const entry = manifest.steps.find(({ role }) => role === "Entry");
  const deployment = manifest.chains["arbitrum-sepolia"];
  const size = deployment.steps.find(({ role }) => role === "Entry").runtime_bytes;
  const template = entry.calldata.slice(-64 - 2 * size, -64);
  const immutables = [deployment.init_hash.slice(2), entry.calldata.slice(-64)];
  const runtime = "0x" + template.replace(/7f0{64}/g, () => "7f" + immutables.shift());

  test("a dry run cannot report success without the pinned Entry runtime", async () => {
    for (const bytecode of ["0x", "0x6000"]) {
      const node = mockNode({ chainId: step.chainId, codes: { [ENTRY]: bytecode } });
      const handler = (method, params) => method === "eth_estimateGas" ? "0x5208" : node(method, params);
      await assert.rejects(glaux.simulate(rpcFor(handler), step), code("wrong-entry"));
    }
  });

  test("a dry run names glaux errors", async () => {
    const node = (result) => (method) => {
      if (method === "eth_chainId") return "0x66eee";
      if (method === "eth_getCode") return runtime;
      return result(method);
    };
    const good = await glaux.simulate(rpcFor(node((method) => (method === "eth_call" ? "0x" : "0x5208"))), step);
    assert.deepEqual(good, { ok: true, gas: 21000n });
    const reverting = node(() => {
      throw rpcError({ code: 3, message: "execution reverted", data: lagging.negative.revertData });
    });
    assert.deepEqual(await glaux.simulate(rpcFor(reverting), step), { ok: false, reason: "BadConfig()" });
    const broken = node(() => {
      throw rpcError({ code: -32603, message: "internal error" });
    });
    await assert.rejects(glaux.simulate(rpcFor(broken), step), kind("rpc"));
    await assert.rejects(glaux.simulate(rpcFor(mockNode()), step), code("chain-mismatch"));
  });

  const wallet = (answers, sent = []) => ({
    sent,
    request: async ({ method, params }) => {
      if (method === "eth_sendTransaction") sent.push(params[0]);
      return answers[method];
    },
  });
  const answers = {
    eth_requestAccounts: ["0x" + "ca".repeat(20)],
    eth_chainId: "0x66eee",
    eth_getCode: "0x6000",
    eth_sendTransaction: word(1),
    eth_getTransactionReceipt: { status: "0x1" },
  };

  test("nothing is sent on the wrong chain or to unknown Entry code", async () => {
    const wrongChain = wallet({ ...answers, eth_chainId: "0x1" });
    await assert.rejects(glaux.sendWithWallet(wrongChain, step), code("chain-mismatch"));
    const wrongCode = wallet(answers);
    await assert.rejects(glaux.sendWithWallet(wrongCode, step), code("wrong-entry"));
    await assert.rejects(glaux.sendWithWallet(undefined, step), code("no-wallet"));
    await assert.rejects(glaux.sendWithWallet(wallet(answers), { ...step, chainId: 1 }), code("wrong-chain"));
    assert.deepEqual([wrongChain.sent, wrongCode.sent], [[], []]);
  });

  test("sends the exact calldata with no value", async () => {
    assert.equal(glaux.keccakHex(runtime), entry.runtime_codehash);
    const provider = wallet({ ...answers, eth_getCode: runtime });
    assert.deepEqual(await glaux.sendWithWallet(provider, step), { hash: word(1), status: "success" });
    assert.deepEqual(provider.sent, [
      { from: "0x" + "ca".repeat(20), to: ENTRY, value: "0x0", data: step.data, chainId: "0x66eee" },
    ]);
  });
});

describe("static page", () => {
  const html = appFile("index.html");
  const ui = appFile("lib/ui.js");
  const library = [...appFile("app.mjs").matchAll(/^import "\.\/lib\/(\w+)\.js";$/gm)].map((match) => match[1]);

  test("loads nothing from elsewhere", () => {
    assert.doesNotMatch(html, /(?:src|href)="(?!\.\/|#|data:)/);
    assert.doesNotMatch(appFile("styles.css"), /@import|url\(/);
    assert.match(html, /default-src 'none'/);
    for (const name of [...library, "start"]) {
      const source = appFile(`lib/${name}.js`);
      assert.doesNotMatch(source, /innerHTML|outerHTML|insertAdjacentHTML|document\.write|eval\(|new Function/, name);
    }
  });

  test("shows the warning", () => {
    const warning = "Unaudited research software — testnets only; do not use with real funds.";
    assert.ok(html.includes(warning));
    assert.ok(appFile("README.md").split("\n").slice(0, 4).includes("> " + warning));
  });

  test("changing the account or block range clears results tied to the previous input", () => {
    const elements = new Map();
    const element = () => Object.assign(new EventTarget(), {
      append() {},
      setAttribute() {},
      removeAttribute() {},
      replaceChildren(...children) { this.children = children; },
    });
    const get = (id) => {
      if (!elements.has(id)) elements.set(id, element());
      return elements.get(id);
    };
    glaux.startUi({ getElementById: get, createElement: element, querySelectorAll: () => [] });
    for (const id of ["account", "from-block", "to-block", "chunk-size"]) {
      const output = get(id === "account" ? "plan-output" : "scan-output");
      output.replaceChildren("previous result");
      get(id).dispatchEvent(new Event("input"));
      assert.deepEqual(output.children, [], id);
    }
  });

  test("every element the script uses is on the page", () => {
    const ids = new Set([...html.matchAll(/\bid="([\w-]+)"/g)].map((match) => match[1]));
    const used = [...ui.matchAll(/\$\("([\w-]+)"\)/g)].map((match) => match[1]);
    assert.ok(used.length > 10);
    for (const id of used) assert.ok(ids.has(id), id);
  });

  test("a page opened from disk loads the same files in the same order", () => {
    const loaded = [];
    const element = () => ({ addEventListener() {} });
    const document = { createElement: element, head: { append: (script) => loaded.push(script) } };
    vm.runInNewContext(appFile("lib/start.js"), { document, location: { protocol: "file:" } });
    assert.deepEqual(loaded.map(({ src }) => src), library.map((name) => `./lib/${name}.js`));
    assert.ok(loaded.every((script) => script.async === false));
  });
});
