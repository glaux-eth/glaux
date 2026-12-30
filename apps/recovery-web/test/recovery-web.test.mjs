// SPDX-License-Identifier: MIT
// Offline tests: node --test apps/recovery-web/test/recovery-web.test.mjs
//
// Expected values come from files of this repository that the app does not use: the deployment manifests, the SDK and
// contract sources, the shared test vectors, and the recorded Sepolia to Arbitrum Sepolia recovery.
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { createCipheriv, createECDH, createHash, generateKeyPairSync, pbkdf2Sync, randomBytes, sign as nodeSign, webcrypto } from "node:crypto";
import { cpSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync } from "node:fs";
import { join as joinPath } from "node:path";
import { describe, test } from "node:test";
import { fileURLToPath } from "node:url";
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
/** The time in every block header of the mocked chain, in seconds. */
const NODE_TIME = 0x6b292400;

/** A small in-memory chain. */
function mockNode({
  chainId = 11155111,
  head = LAST,
  logs = ORIGIN_LOGS,
  txs = ORIGIN_TXS,
  codes = {},
  views = {},
  maxRange = Infinity,
  blockHash = (number) => logs.find((log) => Number(log.blockNumber) === number)?.blockHash ?? word(number),
  transactionCount = 0,
} = {}) {
  return (method, params) => {
    switch (method) {
      case "eth_chainId":
        return glaux.quantity(chainId);
      case "eth_getBlockByNumber": {
        const number = params[0] === "latest" ? head : Number(params[0]);
        return { number: glaux.quantity(number), hash: blockHash(number), timestamp: glaux.quantity(NODE_TIME) };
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

/** Runs panel 5 on a list of documents, the way the page does. */
const catchUp = (documents, absent) => glaux.planCatchUp(JSON.stringify(documents), { absent });
const merge = (documents) => glaux.mergeDescriptor(JSON.stringify(documents));
/** The text of a descriptor whose keys are already in schema order. */
const canonicalText = (descriptor) => JSON.stringify(descriptor, null, 2) + "\n";
const statuses = (report) => Object.fromEntries(report.chains.map((chain) => [chain.chain_id, chain.status]));
const rowOf = (report, chainId) => report.chains.find((chain) => chain.chain_id === chainId);

/** Independent fixture writer for the SDK backup wire format. */
function sealBackup(plaintext, { account = ACCOUNT, key, passphrase, iterations = 100_000 } = {}) {
  const hex = (bytes) => "0x" + bytes.toString("hex");
  const salt = randomBytes(16);
  const iv = randomBytes(12);
  const cipher = createCipheriv("aes-256-gcm", key ?? pbkdf2Sync(passphrase, salt, iterations, 32, "sha256"), iv);
  cipher.setAAD(Buffer.from(`glaux.encrypted-backup.v1:${account}`));
  const ciphertext = Buffer.concat([cipher.update(plaintext, "utf8"), cipher.final(), cipher.getAuthTag()]);
  const parameters = key ? { kdf: "raw-aes256-gcm" } : { kdf: "pbkdf2-sha256", salt: hex(salt), iterations };
  return { schema: "glaux.encrypted-backup.v1", version: 1, account, ...parameters, iv: hex(iv), ciphertext: hex(ciphertext) };
}

/** A page that keeps what the script puts on it. Elements come into being when they are asked for. */
function mockPage(window = {}) {
  const elements = new Map();
  const element = (tagName, namespaceURI) => Object.assign(new EventTarget(), {
    tagName,
    namespaceURI,
    attributes: new Map(),
    ...(tagName === "textarea" ? { value: "" } : {}),
    children: [],
    click() { this.dispatchEvent(new Event("click")); },
    remove() {},
    scrollIntoView() {},
    append(...children) { this.children = [...this.children, ...children]; },
    setAttribute(name, value) { this.attributes.set(name, String(value)); },
    removeAttribute(name) { this.attributes.delete(name); },
    replaceChildren(...children) { this.children = children; },
  });
  const get = (id) => {
    if (!elements.has(id)) elements.set(id, element());
    return elements.get(id);
  };
  const body = element();
  glaux.startUi({
    defaultView: window, body, getElementById: get, createElement: (tag) => element(tag),
    createElementNS: (namespace, tag) => element(tag, namespace), querySelectorAll: () => [],
  });
  return get;
}
const textOf = (node) => (typeof node === "string" ? node : node.children.map(textOf).join(" "));
const findElement = (node, matches) => {
  if (typeof node === "string") return undefined;
  if (matches(node)) return node;
  for (const child of node.children) {
    const found = findElement(child, matches);
    if (found) return found;
  }
};
/** The element that holds exactly this text. */
const findText = (node, text) => findElement(node, ({ children }) => children.length === 1 && children[0] === text);
/** Waits until a panel has finished its task. */
async function settled(output) {
  const pending = ["Working…", "Waiting for the signatures…"];
  for (let i = 0; i < 1000 && pending.includes(textOf(output)); i++) await new Promise((resolve) => setTimeout(resolve, 5));
  return textOf(output);
}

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
    assert.ok(sdk.includes('hashOf("Discover(bytes32)")'));
    // The log right after Configured in the recorded birth.
    assert.equal(glaux.DISCOVER.topic, origin.birth.receipt.logs[1].topics[0]);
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

  test("a migration held only in a snapshot closes classical signing", () => {
    const pack = glaux.parsePackage(JSON.stringify(signedHistory((data) => {
      data.snapshots = [{
        chain_id: 421614, block_number: 1, block_hash: word(1), update_nonce: 2, pq_epoch: 3,
        commitment: commitment(2, 3), pq_root: root(3), mode_pq: false, migra: MIGRA_3,
      }];
    })));
    assert.equal(pack.migra, undefined);
    assert.throws(() => glaux.signingState(pack), code("wrong-state"));
  });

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

  test("offline capsule verification freezes the classical update nonce after MIGRA", () => {
    const { capsule_digest: _digest, ...body } = glaux.buildCapsule(JSON.parse(descriptor((d) => {
      d.pq_changes = [];
      d.updates.forEach((record) => { record.block_bytes = update(record.update_nonce, 1); });
    })));
    const snapshot = (entry, block) => ({
      chain_id: 1, block_number: block, block_hash: word(block), mode_pq: true,
      update_nonce: entry.update_nonce, pq_epoch: entry.pq_epoch, pq_root: entry.pq_root, commitment: entry.commitment,
    });
    const [, first, second] = body.lineage;
    const verify = (later) => {
      const content = { ...body, descriptor: { ...body.descriptor, snapshots: [snapshot(first, 100), snapshot(later, 200)] } };
      return glaux.verifyCapsuleOffline(frameOf(canon({ ...content, capsule_digest: capsuleHash("capsule", content) })));
    };
    assert.equal(verify(first).descriptor.snapshots[1].update_nonce, 1);
    assert.throws(() => verify(second), code("state-mismatch"));
  });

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

  // The same history as event logs. Each event is [name, data] and may add the number of its transaction.
  const emit = {
    configured: (nonce, epoch) => [
      "Configured",
      u(3, 32) + join(...slotsOf(KEYS[nonce]), ZERO32) + u(epoch, 32) + join(...ROOTS[epoch], SALTS[nonce]),
    ],
    update: (nonce) => ["KeyChanged", u(nonce, 32) + u(1, 32) + u(2, 32) + join(slotsOf(KEYS[nonce])[2], SALTS[nonce])],
    reserve: (epoch, ids = ROOTS[epoch]) => ["PqChanged", u(epoch, 32) + join(...ids)],
    migrated: (module = MODULE) => ["Migrated", "00".repeat(12) + module.slice(2) + "cd".repeat(32) + "ef".repeat(32)],
  };
  const exportFor = (account) => (chain_id, ...events) => ({
    chain_id,
    logs: events.map(([name, data, tx = 100 + events.length], i) => ({
      address: account,
      topics: [glaux.EVENTS.find((event) => event.name === name).topic],
      data: "0x" + data,
      blockNumber: "0x64",
      blockHash: word(100),
      logIndex: glaux.quantity(i),
      transactionHash: word(tx),
    })),
  });
  const logsOn = exportFor(glaux.create2Address(C0));
  const rowInner = (row) => inner({ steps: row.transactions });
  const rowActions = (row) => row.transactions.map((transaction) => transaction.actions);
  const signedHistory = (edit) => JSON.parse(descriptor(edit));
  const WHOLE = [emit.configured(0, 1), emit.reserve(2), emit.update(1), emit.reserve(3), emit.update(2)];

  test("lagging chains get their certificates and updates in the order of the history", () => {
    const report = catchUp([logsOn(11155111, ...WHOLE), logsOn(421614, ...WHOLE.slice(0, 3)), signedHistory()], "17000");
    assert.deepEqual(statuses(report), { 17000: "lagging", 421614: "lagging", 11155111: "current" });
    assert.equal(report.highest_update_nonce, 2);
    assert.equal(report.highest_pq_epoch, 3);
    const behind = rowOf(report, 421614);
    assert.deepEqual([behind.update_nonce, behind.updates_behind, behind.pq_epoch], [1, 1, 2]);
    assert.deepEqual(rowActions(behind), [["pq_cert"], ["update"]]);
    assert.deepEqual(rowInner(behind), [pqCert(3, 1), config(2, 3)]);
    assert.deepEqual(behind.transactions.map(({ order }) => order), [1, 2]);
    const fresh = rowOf(report, 17000);
    assert.deepEqual(rowActions(fresh), [["initialize", "pq_cert"], ["update"], ["pq_cert"], ["update"]]);
    assert.deepEqual(fresh.transactions.map(({ data }) => data), plan(pack()).steps.map(({ data }) => data));
  });

  test("once one chain has migrated, the others get MIGRA with the certificates they lack", () => {
    const migrated = logsOn(11155111, emit.configured(0, 1), emit.reserve(2), emit.reserve(3), emit.migrated());
    const behind = logsOn(421614, ...WHOLE.slice(0, 3));
    const history = signedHistory((d) => (d.migra = MIGRA_3_FULL));
    const report = catchUp([migrated, behind, history], "17000");
    assert.deepEqual(report.conflicts, []);
    assert.deepEqual(statuses(report), { 17000: "lagging", 421614: "lagging", 11155111: "current" });
    assert.equal(rowOf(report, 11155111).mode_pq, true);
    assert.deepEqual(rowActions(rowOf(report, 421614)), [["migra"]]);
    assert.deepEqual(rowInner(rowOf(report, 421614)), [MIGRA_3_BUNDLED]);
    assert.deepEqual(rowActions(rowOf(report, 17000)), [["initialize", "migra"]]);
    assert.match(rowOf(report, 17000).warnings.join(" "), /MIGRA is permanent/);

    // The logs of a migration do not hold its signatures.
    const unsigned = catchUp([migrated, behind, logsOn(84532, ...WHOLE), signedHistory()]);
    assert.deepEqual(rowActions(rowOf(unsigned, 421614)), [["pq_cert"], ["update"]]);
    assert.match(rowOf(unsigned, 421614).warnings.join(" "), /signed MIGRA is not in this data/);
    assert.equal(rowOf(unsigned, 84532).status, "blocked");
    assert.match(rowOf(unsigned, 84532).reason, /signed MIGRA is not in this data/);
  });

  test("a scan observes PQ mode without a Migrated log and plans PQ-format certificates", async () => {
    const account = glaux.create2Address(C0);
    const { logs } = logsOn(11155111, ...WHOLE.slice(0, 3));
    const txs = Object.fromEntries(logs.map(({ transactionHash }) =>
      [transactionHash, { hash: transactionHash, to: account, input: config(1, 2) }]));
    const views = accountViews(stateWord({ commitment: commitment(1, 2), updateNonce: 1, modePq: true }), root(2));
    const node = mockNode({ logs, txs, views, head: 101 });
    const bundle = await glaux.scanHistory(rpcFor(node), { address: account, fromBlock: 100 });
    assert.deepEqual(bundle.observed_state, { mode_pq: true, upgraded: false, pq_root: root(2) });
    const row = rowOf(catchUp([bundle, signedHistory()]), 11155111);
    assert.deepEqual([row.mode_pq, rowActions(row), rowInner(row)], [true, [["pq_cert"]], [pqCertInPqMode(3)]]);
  });

  test("a later snapshot cannot clear a mode or upgrade flag observed by a scan", async () => {
    const account = glaux.create2Address(C0);
    const history = signedHistory((d) => {
      d.snapshots = [{
        chain_id: 11155111, block_number: 101, block_hash: word(101), update_nonce: 0,
        pq_epoch: 1, pq_root: root(1), commitment: C0, mode_pq: false, upgrade: null,
      }];
    });
    for (const flags of [{ modePq: true }, { upgraded: true }]) {
      const views = accountViews(stateWord({ commitment: C0, ...flags }), root(1));
      const node = mockNode({ views, logs: [], head: 100 });
      const bundle = await glaux.scanHistory(rpcFor(node), { address: account, fromBlock: 100 });
      const [row] = catchUp([history, bundle]).chains;
      assert.deepEqual([row.status, row.transactions], ["blocked", []]);
      assert.match(row.reason, /State observations disagree/);
    }
  });

  test("newer reserve logs supersede an earlier scan's PQ root", async () => {
    const account = glaux.create2Address(C0);
    const views = accountViews(stateWord({ commitment: C0 }), root(1));
    const node = mockNode({ views, logs: [], head: 99 });
    const bundle = await glaux.scanHistory(rpcFor(node), { address: account, fromBlock: 99 });
    const row = rowOf(catchUp([bundle, logsOn(11155111, ...WHOLE), signedHistory()]), 11155111);
    assert.deepEqual([row.status, row.pq_epoch, row.transactions], ["current", 3, []]);
  });

  test("documents that place a certificate differently are joined into one history", () => {
    // Here update 1 went out before the change to epoch 2.
    const late = signedHistory((d) => {
      d.updates[0].block_bytes = update(1, 1);
      d.pq_changes[0].after_update_nonce = 1;
    });
    const short = signedHistory((d) => {
      d.updates.pop();
      d.pq_changes.pop();
    });
    const [row] = catchUp([late, short], "17000").chains;
    assert.deepEqual(rowInner(row), [pqCert(2, 0), config(1, 2), pqCert(3, 1), config(2, 3)]);
  });

  test("different signed updates, reserves or migrations at one number stop every chain", () => {
    const stopped = (report, kind, number, seenIn) => {
      assert.deepEqual(report.conflicts.map((conflict) => [conflict.kind, conflict.number]), [[kind, number]]);
      assert.deepEqual(report.conflicts[0].variants.map((variant) => variant.seen_in), seenIn);
      assert.match(report.stopped, /equivocation/);
      for (const chain of report.chains) {
        assert.equal(chain.status, "blocked");
        assert.deepEqual(chain.transactions, []);
      }
    };
    const fork = signedHistory((d) => {
      d.updates[1].block_bytes = update(2, 3).replace(curveKey("a5"), curveKey("a6"));
    });
    stopped(catchUp([signedHistory(), fork], "17000"), "update", 2, [["document 1"], ["document 2"]]);

    const otherReserve = logsOn(421614, ...WHOLE.slice(0, 3), emit.reserve(3, reserveIds("55", "33")));
    stopped(catchUp([signedHistory(), otherReserve], "17000"), "pq_reserve", 3, [["document 1"], ["Arbitrum Sepolia"]]);

    const migrated = (chainId, module) =>
      logsOn(chainId, emit.configured(0, 1), emit.reserve(2), emit.reserve(3), emit.migrated(module));
    const otherModule = [migrated(11155111), migrated(421614, "0x" + "99".repeat(20)), signedHistory()];
    stopped(catchUp(otherModule), "migra", 3, [["Ethereum Sepolia"], ["Arbitrum Sepolia"]]);
  });

  test("a missing reserve change is a gap", () => {
    const skipped = catchUp([logsOn(421614, emit.configured(0, 1), emit.reserve(3)), signedHistory()]).chains[0];
    assert.deepEqual(skipped.missing_pq_epochs, [[2, 2]]);
    assert.equal(skipped.status, "blocked");
    assert.match(skipped.reason, /PQ epoch 2/);

    // Logs show the change to epoch 3, but nobody holds its certificate.
    const short = signedHistory((d) => {
      d.updates.pop();
      d.pq_changes.pop();
    });
    const report = catchUp([logsOn(11155111, ...WHOLE.slice(0, 4)), short], "17000");
    assert.deepEqual(statuses(report), { 17000: "blocked", 11155111: "current" });
    assert.match(rowOf(report, 17000).reason, /no certificate/);

    // An absurd epoch in a log must not keep the page busy.
    const forged = logsOn(421614, ...WHOLE, emit.reserve(0xffffffff, ROOTS[2]));
    assert.deepEqual(catchUp([forged, signedHistory()]).gaps, [{ kind: "pq_reserve", missing: [[4, 0xfffffffe]] }]);
  });

  test("a published configuration places a chain whose earlier logs are missing", () => {
    // publishConfig emits Configured again, with the keys and salt of update 1.
    const [row] = catchUp([logsOn(421614, emit.configured(1, 2)), signedHistory()]).chains;
    assert.deepEqual([row.update_nonce, row.missing_updates], [1, []]);
    assert.deepEqual(rowInner(row), [pqCert(3, 1), config(2, 3)]);
    // One that the signed history never went through says nothing.
    const [name, data] = emit.configured(1, 2);
    const report = catchUp([logsOn(421614, [name, data.slice(0, -64) + "77".repeat(32)]), signedHistory()], "17000");
    assert.deepEqual(statuses(report), { 17000: "blocked", 421614: "blocked" });
    assert.match(report.stopped, /Configured log does not fit/);
  });

  test("publishConfig can report an update whose new salt is zero", () => {
    const [name, data] = emit.configured(1, 2);
    const { hex, rootAt } = glaux.decodeBlock(update(1, 2));
    const saltAt = 2 + 2 * (rootAt + 64);
    const history = signedHistory((d) => {
      d.updates = [{ ...d.updates[0], block_bytes: hex.slice(0, saltAt) + join(ZERO32) + hex.slice(saltAt + 64) }];
      d.pq_changes.pop();
    });
    const [row] = catchUp([logsOn(421614, [name, data.slice(0, -64) + join(ZERO32)]), history]).chains;
    assert.deepEqual([row.status, row.update_nonce], ["current", 1]);
  });

  test("descriptor snapshots place a chain, and their commitment is checked", () => {
    const at = (more) =>
      signedHistory((d) => {
        const place = { chain_id: 421614, block_number: 5, block_hash: word(5), update_nonce: 1, pq_epoch: 2 };
        d.snapshots = [{ ...place, commitment: commitment(1, 2), pq_root: root(2), mode_pq: false, ...more }];
      });
    const [row] = catchUp([at()]).chains;
    assert.deepEqual(row.evidence, ["snapshot"]);
    assert.deepEqual(rowInner(row), [pqCert(3, 1), config(2, 3)]);
    assert.match(catchUp([at({ commitment: word(1) })]).chains[0].reason, /different configuration at update 1/);
    assert.deepEqual(catchUp([at({ pq_root: word(1) })]).conflicts.map(({ kind }) => kind), ["pq_reserve"]);
    assert.deepEqual(catchUp([at({ update_nonce: 3 })]).gaps, [{ kind: "update", missing: [[3, 3]] }]);
    const late = { block_number: 6, block_hash: word(6) };
    const report = catchUp([at(), at({ ...late, pq_epoch: 1, pq_root: root(1), commitment: commitment(1, 1) })]);
    assert.match(report.chains[0].reason, /Snapshots disagree/);
    assert.throws(() => catchUp([at({ commitment: {} })]), code("not-hex"));
  });

  const publishedAt = (chain_id, block_number) => ({ chain_id, block_number, tx_hash: word(block_number) });
  const snapshotOf = (chain_id, block_number, nonce, epoch, more) => ({
    chain_id, block_number, block_hash: word(block_number), update_nonce: nonce, pq_epoch: epoch,
    commitment: commitment(nonce, epoch), pq_root: root(epoch), mode_pq: false, ...more,
  });

  test("a merged descriptor keeps the certificates, anchors and snapshots of every document", () => {
    const newer = signedHistory((d) => {
      d.updates[0].published_on = [publishedAt(84532, 7)];
      d.snapshots = [snapshotOf(421614, 5, 1, 2)];
    });
    const stale = signedHistory((d) => {
      d.birth.anchor = publishedAt(11155111, 3);
      d.updates.pop();
      d.pq_changes.pop();
      d.updates[0].published_on = [publishedAt(11155111, 4)];
      d.snapshots = [snapshotOf(11155111, 9, 1, 2), snapshotOf(11155111, 3, 0, 2)];
    });
    const expected = canonicalText(signedHistory((d) => {
      d.birth.anchor = publishedAt(11155111, 3);
      d.updates[0].published_on = [publishedAt(84532, 7), publishedAt(11155111, 4)];
      d.snapshots = [snapshotOf(421614, 5, 1, 2), snapshotOf(11155111, 3, 0, 2), snapshotOf(11155111, 9, 1, 2)];
    }));
    for (const documents of [[stale, newer], [newer, stale]]) {
      const merged = merge(documents);
      assert.equal(merged.text, expected);
      assert.deepEqual([merged.account, merged.notes], [glaux.create2Address(C0), []]);
    }
    assert.equal(glaux.mergeDescriptor(expected).text, expected);
    assert.equal(glaux.serializeDescriptor(JSON.parse(expected)), expected);
    assert.deepEqual(inner(plan(glaux.parsePackage(expected))), inner(plan(pack())));
  });

  test("a merged descriptor needs every signed certificate, which may come from MIGRA", () => {
    const stripped = (migra) => signedHistory((d) => {
      for (const item of d.pq_changes) delete item.certificate;
      if (migra) d.migra = migra;
    });
    assert.throws(() => merge([stripped()]), code("missing-certificate"));
    const whole = signedHistory((d) => (d.migra = MIGRA_3_FULL));
    assert.equal(merge([stripped(MIGRA_3_FULL)]).text, canonicalText(whole));
    // The canonical form of one descriptor adds nothing to it.
    assert.equal(glaux.serializeDescriptor(stripped(MIGRA_3_FULL)), canonicalText(stripped(MIGRA_3_FULL)));
    // The form with the most certificates is kept, and the page says that the other one is not in the file.
    const both = merge([signedHistory((d) => (d.migra = MIGRA_3)), whole]);
    assert.equal(both.text, canonicalText(whole));
    assert.match(both.notes.join(" "), /more than one signed MIGRA/);
  });

  test("equivalent PQ certificates select the same bytes in either document order", () => {
    const first = signedHistory();
    const second = structuredClone(first);
    const certificate = second.pq_changes[0].certificate;
    second.pq_changes[0].certificate = certificate.slice(0, -2) + (certificate.endsWith("ff") ? "00" : "ff");
    const expected = [certificate, second.pq_changes[0].certificate].sort()[0];
    for (const documents of [[first, second], [second, first]]) {
      assert.ok(JSON.parse(merge(documents).text).pq_changes[0].certificate === expected);
    }
  });

  test("a backup requires the certificate to be recorded on each PQ change", async () => {
    const descriptor = signedHistory((d) => (d.migra = MIGRA_3_FULL));
    delete descriptor.pq_changes[0].certificate;
    const key = Buffer.alloc(32, 0x11);
    const backup = sealBackup(canonicalText(descriptor), { account: descriptor.account, key });
    await assert.rejects(glaux.decryptBackup(backup, key), code("bad-backup"));
  });

  test("a merged descriptor never carries a snapshot that the SDK would refuse", () => {
    // This chain took update 1 before the certificate for epoch 2. The descriptor has them the other way round.
    const other = merge([signedHistory((d) => (d.snapshots = [snapshotOf(421614, 5, 1, 1)]))]);
    assert.equal(other.text, canonicalText(signedHistory()));
    assert.match(other.notes.join(" "), /Arbitrum Sepolia at block 5 is left out/);

    const wrong = signedHistory((d) => (d.snapshots = [snapshotOf(421614, 5, 1, 2, { commitment: word(1) })]));
    assert.throws(() => merge([wrong]), code("state-mismatch"));
    const upgrade = (epoch, target) => ({
      epoch, target: "0x" + target.repeat(20), code_hash: word(1), scheme: glaux.ZERO_ADDRESS, scheme_epoch: 0,
      scheme_code_hash: ZERO32, publication_key: word(2),
    });
    const upgraded = (...records) => signedHistory((d) => {
      d.snapshots = records.map((record, i) => snapshotOf(421614, 5 + i, 1, 2, { upgrade: record }));
    });
    const good = upgraded(null, upgrade(1, "aa"), upgrade(2, "bb"));
    assert.equal(merge([good]).text, canonicalText(good));
    assert.throws(() => merge([upgraded(upgrade(1, "aa"), upgrade(1, "bb"))]), code("state-mismatch"));
    assert.throws(() => merge([upgraded(upgrade(2, "aa"), upgrade(1, "bb"))]), code("state-mismatch"));
    const partial = signedHistory((d) => (d.snapshots = [snapshotOf(421614, 5, 1, 2)]));
    const detailed = upgraded(upgrade(1, "aa"));
    for (const documents of [[partial, detailed], [detailed, partial]]) {
      assert.equal(merge(documents).text, canonicalText(detailed));
    }
    const later = signedHistory((d) => (d.snapshots = [snapshotOf(421614, 6, 1, 2)]));
    assert.deepEqual(JSON.parse(merge([detailed, later]).text).snapshots, [...detailed.snapshots, ...later.snapshots]);
  });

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

    // In the logs, the PqChanged of INIT_RESERVE belongs to the update after it and is no certificate.
    const logs = exportFor(account)(
      421614,
      ["Configured", u(3, 32) + join(...slotsOf(KEYS[0]), ZERO32) + u(0, 32) + join(...noIds, ZERO32)],
      [...emit.reserve(1), 1],
      ["KeyChanged", u(1, 32) + u(4, 32) + u(0, 32) + join(root(1), word(1)), 1],
    );
    const [row] = catchUp([logs, { birth, blocks: [init, replace] }]).chains;
    assert.equal(row.reason, null);
    assert.equal(row.pq_epoch, 1);
    assert.deepEqual(rowInner(row), [SELECTORS["glaux.config"] + replace.slice(2)]);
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

  test("offline catch-up splits a MIGRA larger than the production calldata cap", () => {
    const keySets = [["11", "22"], ["31", "32", "33", "34"], ["41", "42", "43", "44"], ["51", "52", "53", "54"]];
    const open = (i) => u(i + 1, 4) + join(...reserveIds(...keySets[i]));
    const certificates = keySets.slice(1).map((next, i) => open(i) + join(...reserveIds(...next)) +
      leg(0, keySets[i][0]) + leg(1, keySets[i][1]) + next.map((key, index) => leg(index, key)).join(""));
    const tail = open(3) + "00".repeat(84) + leg(0, keySets[3][0]) + leg(1, keySets[3][1]);
    const migration = SELECTORS["glaux.migra"] + "03" + certificates.join("") + tail;
    assert.ok(glaux.hexLength(migration) > glaux.MAX_CALLDATA_BYTES);
    const history = signedHistory((d) => {
      d.updates = [];
      d.pq_changes = [];
      d.snapshots = [{
        chain_id: 421614, block_number: 1, block_hash: word(1), update_nonce: 0, pq_epoch: 4, mode_pq: true,
        commitment: C0, pq_root: glaux.pqRoot(4, reserveIds(...keySets[3])), migra: migration,
      }];
    });
    const row = rowOf(catchUp([history], "17000"), 17000);
    assert.equal(row.reason, null);
    assert.deepEqual(rowActions(row), [["initialize", "pq_cert"], ["migra"]]);
    assert.equal(rowInner(row)[1], SELECTORS["glaux.migra"] + "02" + certificates.slice(1).join("") + tail);
    assert.match(row.warnings.join(" "), /does not fit in one transaction.*MIGRA is permanent/);
    assert.ok(row.transactions.every(({ data }) => glaux.hexLength(data) <= glaux.MAX_CALLDATA_BYTES));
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
    assert.match(plan(raw, chain(2, 3)).warnings.join(" "), /MIGRA is permanent/);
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

  test("rejects malformed JSON-RPC envelopes before classifying provider errors", async () => {
    const error = { code: 3, message: "execution reverted" };
    for (const fields of [
      { result: "0x", error },
      {},
      { error: null },
      { error: { ...error, code: "3" } },
      { error: { ...error, message: null } },
      { error, jsonrpc: "1.0" },
    ]) {
      const fetch = async (_, { body }) => reply(200, { jsonrpc: "2.0", id: JSON.parse(body).id, ...fields });
      await assert.rejects(glaux.createRpc("https://rpc.example/", { fetch }).call("eth_call"), kind("shape"));
    }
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

describe("custom chains and RPC URLs", () => {
  const CUSTOM = 17000;
  const PATH_MARKER = ["0123456789abcdef", "0123456789abcdef"].join("");
  const KEYED = `https://rpc.example/v3/${PATH_MARKER}?token=hunter2-hunter2`;
  const keyedRpc = (handler) => glaux.createRpc(KEYED, { fetch: mockFetch(handler), sleep: async () => {} });
  const blocks = JSON.stringify({ birth: BIRTH, blocks: [BLOCK_1, BLOCK_2] });
  const customReads = {
    probe: (rpc) => glaux.probeAccount(rpc, { address: ACCOUNT, expectedChainId: CUSTOM }),
    scan: (rpc) => glaux.scanHistory(rpc, { address: ACCOUNT, fromBlock: FIRST, expectedChainId: CUSTOM }),
    "dry run": (rpc) => glaux.simulate(rpc, { chainId: CUSTOM, data: origin.birth.input }),
  };

  function pinnedCodes(t) {
    // Stub hashing only for the synthetic runtimes. Their pins are checked against the manifest above.
    const hash = glaux.keccakHex;
    const pins = new Map(glaux.CONTRACTS.map(({ codeHash }, index) => [glaux.uintHex(index + 1, 1), codeHash]));
    t.mock.method(glaux, "keccakHex", (code) => pins.get(code) ?? hash(code));
    return Object.fromEntries(glaux.CONTRACTS.map(({ address }, index) => [address.toLowerCase(), glaux.uintHex(index + 1, 1)]));
  }

  test("a chain outside the recorded testnets needs its ID", () => {
    assert.equal(glaux.resolveChainId("base-sepolia", ""), 84532);
    assert.equal(glaux.resolveChainId("custom", "17000"), CUSTOM);
    for (const typed of ["", "0x4268", "-1", undefined]) {
      assert.throws(() => glaux.resolveChainId("custom", typed), code("bad-number"), String(typed));
    }
    assert.throws(() => glaux.resolveChainId("custom", "0"), code("out-of-range"));
  });

  test("a custom chain is inspected, scanned and simulated after all six runtime reads at the same block", async (t) => {
    const node = mockNode({
      chainId: CUSTOM,
      codes: { ...pinnedCodes(t), [ACCOUNT]: glaux.cloneRuntime(IMPLEMENTATION) },
      views: accountViews(stateWord({ commitment: FINAL_C, nonce: 1, updateNonce: 2 })),
    });
    for (const [name, read] of Object.entries(customReads)) {
      const requests = [];
      const result = await read(rpcFor((method, params) => method === "eth_estimateGas" ? "0x5208" : node(method, params), { requests }));
      assert.deepEqual(requests.slice(0, 2).map(({ method }) => method), ["eth_chainId", "eth_getBlockByNumber"], name);
      assert.deepEqual(requests.slice(2, 8).map(({ method, params }) => [method, ...params]),
        glaux.CONTRACTS.map(({ address }) => ["eth_getCode", address.toLowerCase(), glaux.quantity(LAST)]), name);
      assert.ok(requests.filter(({ method }) => method === "eth_call").every(({ params }) => params[1] === glaux.quantity(LAST)), name);
      if (name === "probe") assert.equal(result.state.updateNonce, 2);
      else if (name === "scan") assert.equal(result.complete, true);
      else {
        assert.equal(result.ok, true);
        const [estimate] = requests.filter(({ method }) => method === "eth_estimateGas");
        assert.equal(estimate.params[1], glaux.quantity(LAST));
      }
    }
  });

  test("an RPC on another chain than the one typed is refused before anything else is asked", async () => {
    const operations = {
      probe: (rpc) => glaux.probeAccount(rpc, { address: ACCOUNT, expectedChainId: CUSTOM }),
      scan: (rpc) => glaux.scanHistory(rpc, { address: ACCOUNT, fromBlock: FIRST, expectedChainId: CUSTOM }),
      deployment: (rpc) => glaux.requireDeployment(rpc, { expectedChainId: CUSTOM }),
      "dry run": (rpc) => glaux.simulate(rpc, { chainId: CUSTOM, data: origin.birth.input }),
    };
    for (const [name, operation] of Object.entries(operations)) {
      const requests = [];
      await assert.rejects(operation(rpcFor(mockNode({ chainId: 1 }), { requests })), code("chain-mismatch"), name);
      assert.deepEqual(requests.map(({ method }) => method), ["eth_chainId"], name);
    }
  });

  test("calldata for a custom chain needs the ID a person typed, and carries a warning", () => {
    const pack = glaux.parsePackage(blocks);
    const plan = glaux.planTransactions(pack, freshTarget(CUSTOM), { expectedChainId: CUSTOM });
    const recorded = glaux.planTransactions(pack, freshTarget(), { expectedChainId: 421614 });
    assert.deepEqual(plan.steps.map(({ data }) => data), recorded.steps.map(({ data }) => data));
    assert.match(plan.warnings[0], /17000 is not one of the recorded testnets/);
    assert.doesNotMatch(recorded.warnings.join(" "), /recorded testnets/);
    assert.match(glaux.formatCastSend(plan.steps[0]), /--chain 17000 /);
    assert.throws(() => glaux.planTransactions(pack, freshTarget(CUSTOM)), code("wrong-chain"));
    for (const chainId of [1, 421614]) {
      assert.throws(() => glaux.planTransactions(pack, freshTarget(chainId), { expectedChainId: CUSTOM }), code("chain-mismatch"));
    }
  });

  test("a chain without the pinned contracts is refused", async () => {
    const node = mockNode({ chainId: CUSTOM, codes: { [ENTRY]: "0x6000" } });
    await assert.rejects(glaux.requireDeployment(rpcFor(node), { expectedChainId: CUSTOM }), (error) => {
      assert.match(error.message, /GlauxAccount, GlauxEntry/);
      return code("wrong-deployment")(error);
    });
  });

  test("only the harmless part of an RPC URL is shown", () => {
    const shown = {
      "https://sepolia.base.org": "https://sepolia.base.org",
      "http://localhost:8545": "http://localhost:8545",
      [KEYED]: "https://rpc.example/redacted",
      "https://rpc.example/?key=1": "https://rpc.example/redacted",
      [`https://${PATH_MARKER}.eth.rpc.example:8443/`]: "https://redacted.eth.rpc.example:8443",
    };
    for (const [url, expected] of Object.entries(shown)) {
      assert.equal(glaux.redactRpcUrl(url), expected);
      assert.equal(glaux.redactRpcUrl(expected), expected);
    }
    for (const bad of ["https://user:hunter2@rpc.example", "https://hunter2@rpc.example", "http://rpc.example/hunter2", "wss://rpc.example/hunter2", "data:,hunter2"]) {
      assert.throws(() => glaux.redactRpcUrl(bad), (error) => {
        assert.doesNotMatch(error.message, /hunter2/);
        return code("bad-url")(error);
      });
    }
  });

  test("exports name the RPC without its key", async (t) => {
    const views = accountViews(stateWord({ commitment: FINAL_C, nonce: 1, updateNonce: 2 }));
    const node = mockNode({ chainId: CUSTOM, views, codes: { ...pinnedCodes(t), [ACCOUNT]: glaux.cloneRuntime(IMPLEMENTATION) } });
    const bundle = await glaux.scanHistory(keyedRpc(node), { address: ACCOUNT, fromBlock: FIRST, expectedChainId: CUSTOM });
    const report = catchUp([bundle], "84532");
    assert.equal(bundle.rpc, "https://rpc.example/redacted");
    assert.deepEqual(rowOf(report, CUSTOM).rpcs, ["https://rpc.example/redacted"]);
    assert.deepEqual(statuses(report), { [CUSTOM]: "current", 84532: "lagging" });
    // A URL that another tool wrote into the data is redacted as well, or refused.
    const foreign = catchUp([{ ...bundle, rpc: KEYED }]);
    assert.deepEqual(rowOf(foreign, CUSTOM).rpcs, ["https://rpc.example/redacted"]);
    for (const value of [bundle, bundle.descriptor, report, foreign]) {
      assert.doesNotMatch(JSON.stringify(value), new RegExp(`${PATH_MARKER}|hunter2`));
    }
    assert.throws(() => catchUp([{ ...bundle, rpc: "https://user:hunter2@rpc.example" }]), code("bad-url"));
  });

  test("an RPC error that repeats the key is cleaned", async () => {
    const failing = keyedRpc(() => {
      throw rpcError({ code: -32001, message: `project ${PATH_MARKER} is not allowed, see ${KEYED}` });
    });
    await assert.rejects(failing.call("eth_chainId"), (error) => {
      assert.equal(error.message, "eth_chainId: the RPC returned an error");
      return kind("rpc")(error);
    });
  });

  test("each unpinned runtime stops every custom read before account data", async (t) => {
    const codes = pinnedCodes(t);
    for (const { role, address } of glaux.CONTRACTS) {
      const node = mockNode({ chainId: CUSTOM, codes: { ...codes, [address.toLowerCase()]: "0x6000" } });
      for (const read of Object.values(customReads)) {
        const requests = [];
        await assert.rejects(read(rpcFor(node, { requests })), code("wrong-deployment"), role);
        assert.deepEqual(requests.map(({ method }) => method), ["eth_chainId", "eth_getBlockByNumber", ...Array(6).fill("eth_getCode")]);
      }
    }
  });

  test("custom reads discard results if the checked block changes", async (t) => {
    const codes = { ...pinnedCodes(t), [ACCOUNT]: glaux.cloneRuntime(IMPLEMENTATION) };
    for (const [name, read] of Object.entries(customReads)) {
      let blocks = 0;
      const node = mockNode({ chainId: CUSTOM, codes, blockHash: () => word(++blocks),
        views: accountViews(stateWord({ commitment: FINAL_C, updateNonce: 2 })) });
      await assert.rejects(read(rpcFor((method, params) => method === "eth_estimateGas" ? "0x5208" : node(method, params))),
        kind("shape"), name);
    }
  });

  test("the account panel fetches only on submit and displays the redacted endpoint", async (t) => {
    const requests = [];
    t.mock.method(globalThis, "fetch", mockFetch(mockNode({ chainId: CUSTOM, codes: pinnedCodes(t) }), requests));
    const get = mockPage();
    get("chain").value = "custom";
    get("chain").dispatchEvent(new Event("change"));
    get("chain-id").value = String(CUSTOM);
    get("account").value = ACCOUNT;
    get("rpc-url").value = KEYED + "#fragment-marker";
    assert.deepEqual(requests, []);
    get("connection").dispatchEvent(new Event("submit"));
    await new Promise((resolve) => setImmediate(resolve));
    assert.equal(requests[0].url, KEYED);
    const rendered = textOf(get("probe-output"));
    assert.match(rendered, /https:\/\/rpc\.example\/redacted/);
    assert.doesNotMatch(rendered, /hunter2|fragment-marker|0123456789abcdef/);
  });

  test("URL credential fragments and arbitrary error payloads stay out of surfaced errors", async () => {
    const url = "https://rpc.example/v2/path-marker?api_key=q1#fragment-marker";
    const response = "path-marker q1 fragment-marker https://user-marker:pass-marker@example.org/v3/other-marker";
    const rpc = glaux.createRpc(url, { fetch: mockFetch(() => {
      throw rpcError({ code: -32000, message: response, data: { details: response } });
    }) });
    assert.equal(glaux.redactRpcUrl(url), "https://rpc.example/redacted");
    assert.equal(new URL(rpc.url).hash, "");
    await assert.rejects(rpc.call("eth_chainId"), (error) => {
      assert.doesNotMatch(error.message, /marker|q1/);
      assert.equal(error.code, -32000);
      assert.equal(error.data, undefined);
      return kind("rpc")(error);
    });
  });
});

describe("multichain catch-up", () => {
  const originLogs = ORIGIN_STEPS.flatMap((step) => step.receipt.logs);
  // Configured, four Discover, KeyChanged, Discover, KeyChanged, Discover, and the anonymous log of the spend.
  const deliveryLogs = lagging.delivery.receipt.logs;
  const ethereum = { chain_id: 11155111, logs: originLogs };
  const arbitrum = (logs = deliveryLogs) => ({ chain_id: 421614, logs });
  const signed = { birth: BIRTH, blocks: [BLOCK_1, BLOCK_2] };
  const updatesOf = (row) => row.transactions.map(({ updates }) => updates);

  test("places the two recorded chains and plans for untouched ones", () => {
    const report = catchUp([ethereum, arbitrum(), signed], "84532, 17000");
    assert.deepEqual(statuses(report), { 17000: "lagging", 84532: "lagging", 421614: "current", 11155111: "current" });
    assert.deepEqual([report.account, report.highest_update_nonce, report.stopped], [ACCOUNT, 2, null]);
    assert.deepEqual([report.conflicts, report.gaps, report.other_logs], [[], [], 1]);
    const { steps } = glaux.planTransactions(glaux.parsePackage(JSON.stringify(signed)), freshTarget(84532));
    const base = rowOf(report, 84532);
    assert.deepEqual(base.transactions.map(({ data }) => data), steps.map(({ data }) => data));
    assert.deepEqual(base.transactions.map(({ actions }) => actions), [["initialize", "update"], ["update"]]);
    assert.deepEqual([base.deployed, base.updates_behind], [false, 2]);
    assert.match(rowOf(report, 17000).warnings.join(" "), /not one of the recorded testnets/);
    assert.deepEqual(JSON.parse(JSON.stringify(report)), report);
  });

  test("finds how far a chain lags behind the highest update seen", () => {
    const born = rowOf(catchUp([ethereum, arbitrum(deliveryLogs.slice(0, 5)), signed]), 421614);
    assert.deepEqual([born.status, born.update_nonce, born.updates_behind], ["lagging", 0, 2]);
    assert.deepEqual(updatesOf(born), [[1], [2]]);
    const half = rowOf(catchUp([ethereum, arbitrum(deliveryLogs.slice(0, 7)), signed]), 421614);
    assert.deepEqual([half.status, half.update_nonce, half.updates_behind], ["lagging", 1, 1]);
    assert.deepEqual(updatesOf(half), [[2]]);
  });

  test("Discover logs alone give a lower bound", () => {
    const discover = deliveryLogs.filter((log) => log.topics[0] === glaux.DISCOVER.topic);
    assert.equal(discover.length, 6);
    const [row] = catchUp([arbitrum(discover.slice(0, 5)), signed]).chains;
    assert.deepEqual([row.update_nonce, row.evidence], [1, ["discover"]]);
    assert.deepEqual(updatesOf(row), [[2]]);
    assert.match(row.warnings.join(" "), /may be further ahead/);

    // A key nobody signed in: the history here is not the newest one.
    const stranger = { ...discover[5], topics: [glaux.DISCOVER.topic, word(9)] };
    const report = catchUp([arbitrum([...discover.slice(0, 5), stranger]), signed], "84532");
    assert.deepEqual(report.gaps, [{ kind: "discover", chain_id: 421614, slot_hash: word(9) }]);
    assert.deepEqual(statuses(report), { 84532: "blocked", 421614: "blocked" });
  });

  test("descriptor anchors show which chains took which update", () => {
    const anchor = (chain_id) => ({ chain_id, block_number: 1, tx_hash: word(1) });
    const record = (update_nonce, block_bytes, chains) => ({
      update_nonce,
      op: glaux.decodeBlock(block_bytes).opName,
      block_bytes,
      published_on: chains.map(anchor),
    });
    const updates = [record(1, BLOCK_1, [11155111, 421614]), record(2, BLOCK_2, [11155111])];
    const report = catchUp({ ...birthDescriptor, updates });
    assert.deepEqual(statuses(report), { 421614: "lagging", 11155111: "current" });
    assert.deepEqual(updatesOf(rowOf(report, 421614)), [[2]]);
  });

  test("a missing signed block stops every chain", () => {
    const report = catchUp([ethereum, arbitrum(deliveryLogs.slice(0, 5)), { birth: BIRTH, blocks: [BLOCK_1] }], "84532");
    assert.deepEqual(report.gaps, [{ kind: "update", missing: [[2, 2]] }]);
    assert.match(report.stopped, /signed block of update 2 is not in this data/);
    assert.ok(report.chains.every((chain) => chain.status === "blocked" && chain.transactions.length === 0));
    assert.equal(rowOf(report, 421614).updates_behind, 2);
    assert.match(catchUp([ethereum]).stopped, /birth segment is not in this data/);
  });

  test("a missing log makes the state of that chain uncertain", () => {
    // Without update 1 and its Discover log.
    const report = catchUp([arbitrum(deliveryLogs.filter((_, i) => i !== 5 && i !== 6)), signed], "84532");
    assert.deepEqual(statuses(report), { 84532: "lagging", 421614: "blocked" });
    assert.deepEqual(rowOf(report, 421614).missing_updates, [[1, 1]]);
    assert.match(rowOf(report, 421614).reason, /logs of update 1 are missing/);
  });

  test("two chains with different updates at one nonce are a conflict", () => {
    const forked = deliveryLogs.slice(0, 8);
    forked[7] = { ...forked[7], data: forked[7].data.slice(0, -64) + "11".repeat(32) };
    const report = catchUp([ethereum, arbitrum(forked), signed], "84532");
    assert.equal(report.conflicts.length, 1);
    const [{ kind: what, number, variants }] = report.conflicts;
    assert.deepEqual([what, number], ["update", 2]);
    assert.deepEqual(variants.map((variant) => variant.seen_in), [["document 3", "Ethereum Sepolia"], ["Arbitrum Sepolia"]]);
    assert.equal(variants[1].new_salt, "0x" + "11".repeat(32));
    assert.match(report.stopped, /equivocation/);
    assert.ok(report.chains.every((chain) => chain.status === "blocked" && chain.transactions.length === 0));
  });

  test("same event fields cannot hide two different signed versions of an update", () => {
    const block = glaux.decodeBlock(BLOCK_1);
    const signatureStart = 2 + 2 * (block.xAt + 32);
    const other = BLOCK_1.slice(0, signatureStart) + (BLOCK_1[signatureStart] === "f" ? "e" : "f") + BLOCK_1.slice(signatureStart + 1);
    const report = catchUp([signed, { birth: BIRTH, blocks: [other] }, { chain_id: 1, logs: [] }], "84532");
    assert.deepEqual(report.conflicts.map(({ kind, number }) => [kind, number]), [["update", 1]]);
    assert.ok(report.chains.every((chain) => chain.status === "blocked" && chain.transactions.length === 0));
  });

  for (const [op, index, newKind] of [[glaux.OP.REPLACE, 2, 1], [glaux.OP.ADD, 3, 2]]) {
    test(`${glaux.OP_NAMES[op]} compares P-256 signatures by low-s and delivers the original bytes`, () => {
      // Synthetic signatures exercise the codec and planner without requiring a signer.
      const signature = (kind, r = word(1), s = word(2)) => {
        const webAuthn = kind === 2 ? glaux.concatHex("0x25", "0x" + "05".repeat(37), "0x00027b7d") : "0x";
        return glaux.concatHex(webAuthn, r, s);
      };
      const kinds = [1, 2, 3];
      const keys = ["0x" + "11".repeat(64), "0x" + "22".repeat(64), "0x" + "33".repeat(20)];
      const slots = keys.map((key, i) => glaux.slotHash(kinds[i], key));
      const typedKey = (kind, key) => glaux.concatHex(glaux.uintHex(kind, 1), key);
      const birth = glaux.concatHex("0x03", ...slots, "0x00000000", ZERO32, ZERO32, ZERO32, ZERO32, ZERO32,
        ...keys.map((key, i) => glaux.concatHex(typedKey(kinds[i], key), signature(kinds[i]))));
      const update = ([first, second, proof]) => glaux.concatHex(
        "0x04", typedKey(1, keys[0]), typedKey(2, keys[1]), slots[2], glaux.commitX(ZERO32, ZERO32),
        first, second, glaux.uintHex(op, 1), glaux.uintHex(index, 1), ZERO32, ZERO32, word(3),
        typedKey(newKind, "0x" + "44".repeat(64)), proof,
      );
      const sigKinds = [1, 2, newKind];
      const original = update(sigKinds.map((kind) => signature(kind)));
      const highS = "0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc63254f"; // P-256 order minus 2
      for (const [i, sigKind] of sigKinds.entries()) {
        const variant = (sig) => update(sigKinds.map((kind, j) => i === j ? sig : signature(kind)));
        const relayed = variant(signature(sigKind, word(1), highS));
        assert.equal(glaux.decodeBlock(relayed).hex, relayed);
        const report = catchUp([{ birth, blocks: [relayed] }, { birth, blocks: [original] }], "84532, 421614");
        assert.deepEqual(report.conflicts, [], `signature ${i}`);
        assert.equal(report.stopped, null);
        assert.deepEqual(statuses(report), { 84532: "lagging", 421614: "lagging" });
        for (const row of report.chains) {
          const [transaction] = row.transactions;
          assert.equal(glaux.decodeEntryCalldata(transaction.data).accountCalldata,
            glaux.concatHex(SELECTORS["glaux.config"], relayed));
        }

        const different = variant(signature(sigKind, word(4), highS));
        const conflict = catchUp([{ birth, blocks: [original] }, { birth, blocks: [different] }], "84532, 421614");
        assert.deepEqual(conflict.conflicts.map(({ kind, number }) => [kind, number]), [["update", 1]]);
        assert.match(conflict.stopped, /equivocation/);
        assert.ok(conflict.chains.every((chain) => chain.status === "blocked" && chain.transactions.length === 0));
      }
    });
  }

  test("forbidden object keys are rejected even inside otherwise unused descriptor metadata", () => {
    for (const key of ["__proto__", "constructor", "prototype"]) {
      const text = JSON.stringify({ ...birthDescriptor, snapshots: [JSON.parse(`{"${key}":{}}`)] });
      assert.throws(() => glaux.parsePackage(text), code("bad-json"));
      assert.throws(() => glaux.planCatchUp(text), code("bad-json"));
    }
  });

  test("duplicate keys are refused in pasted JSON, including escaped spellings", () => {
    const text = '{"chain_id": 421614, "chain_\\u0069d": 84532, "logs": []}';
    assert.throws(() => glaux.planCatchUp(text), code("bad-json"));
    assert.throws(() => glaux.joinDocuments([text]), code("bad-json"));
    assert.throws(() => glaux.parsePackage('{"blocks": [], "blocks": []}'), code("bad-json"));
    assert.deepEqual(glaux.parseJson('{"one": "{ \\"x\\": [] }", "two": [{"one": 2}]}'), {
      one: '{ "x": [] }', two: [{ one: 2 }],
    });
  });

  test("the signed parts of an incomplete bundle still count", async () => {
    const views = accountViews(stateWord({ commitment: FINAL_C, nonce: 1, updateNonce: 2 }));
    const node = mockNode({ views, logs: ORIGIN_LOGS.slice(1) });
    const bundle = await glaux.scanHistory(rpcFor(node), { address: ACCOUNT, fromBlock: FIRST });
    assert.equal(bundle.complete, false);
    const report = catchUp([bundle, { birth: BIRTH }], "84532");
    assert.deepEqual(statuses(report), { 84532: "lagging", 11155111: "current" });
    assert.deepEqual(updatesOf(rowOf(report, 84532)), [[1], [2]]);
  });

  test("a scan that sees a higher state nonce than its logs exposes the global signed gap", async () => {
    const views = accountViews(stateWord({ commitment: FINAL_C, updateNonce: 2 }));
    const node = mockNode({ views, logs: ORIGIN_LOGS.slice(0, 2) });
    const bundle = await glaux.scanHistory(rpcFor(node), { address: ACCOUNT, fromBlock: FIRST });
    assert.equal(bundle.complete, false);
    const report = catchUp([bundle], "84532");
    assert.deepEqual(report.gaps, [{ kind: "update", missing: [[2, 2]] }]);
    assert.deepEqual(statuses(report), { 84532: "blocked", 11155111: "blocked" });
  });

  test("an anchored scan at update zero proves deployment even without account logs", async () => {
    const views = accountViews(stateWord({ commitment: BIRTH_C }));
    const node = mockNode({ views, logs: [] });
    const bundle = await glaux.scanHistory(rpcFor(node), { address: ACCOUNT, fromBlock: FIRST });
    assert.equal(bundle.observed_update_nonce, 0);
    assert.throws(() => catchUp([bundle, signed], "11155111"), code("ambiguous"));
    const row = rowOf(catchUp([bundle, signed]), 11155111);
    assert.deepEqual([row.status, row.deployed, row.transactions], ["blocked", true, []]);
    assert.match(row.reason, /does not show where the chain stands/);
  });

  test("an observed nonce must agree with the update logs at the scan block", async () => {
    const views = accountViews(stateWord({ commitment: BIRTH_C }));
    const logs = ORIGIN_LOGS.slice(0, 2);
    const node = mockNode({ views, logs });
    const scan = (toBlock) => glaux.scanHistory(rpcFor(node), { address: ACCOUNT, fromBlock: FIRST, toBlock });
    const inconsistent = await scan(Number(logs[1].blockNumber));
    assert.deepEqual([inconsistent.complete, inconsistent.observed_update_nonce], [false, 0]);
    const [blocked] = catchUp([inconsistent, signed]).chains;
    assert.deepEqual([blocked.status, blocked.transactions], ["blocked", []]);
    assert.match(blocked.reason, /scan at block .* disagrees with the update logs/);

    const earlier = await scan(Number(logs[0].blockNumber));
    const [lagging] = catchUp([earlier, { ...ethereum, logs }, signed]).chains;
    assert.deepEqual([lagging.status, updatesOf(lagging)], ["lagging", [[2]]]);
  });

  test("a scan observation must agree with the log block hash on its chain", async () => {
    const logs = ORIGIN_LOGS.slice(0, 2);
    const last = logs.at(-1);
    const views = accountViews(stateWord({ commitment: origin.replace_a.after.commitment, updateNonce: 1 }));
    const node = mockNode({ views, logs });
    const bundle = await glaux.scanHistory(rpcFor(node), { address: ACCOUNT, fromBlock: FIRST, toBlock: Number(last.blockNumber) });
    assert.equal(bundle.to_block_hash, last.blockHash);
    assert.deepEqual(statuses(catchUp([bundle, signed], "84532")), { 84532: "lagging", 11155111: "lagging" });

    const report = catchUp([{ ...bundle, to_block_hash: word(1) }, signed], "84532");
    assert.deepEqual(statuses(report), { 84532: "lagging", 11155111: "blocked" });
    const blocked = rowOf(report, 11155111);
    assert.match(blocked.reason, /a log and a scan disagree on the hash of block/i);
    assert.deepEqual(blocked.transactions, []);
  });

  test("anchored scan observations carry upgrade and PQ reserve evidence into catch-up", async () => {
    const scan = (flags, root) => {
      const views = accountViews(stateWord({ commitment: BIRTH_C, ...flags }), root);
      const node = mockNode({ views, logs: ORIGIN_LOGS.slice(0, 1) });
      return glaux.scanHistory(rpcFor(node), { address: ACCOUNT, fromBlock: FIRST });
    };
    const getRow = (bundle) => rowOf(catchUp([bundle, signed]), 11155111);
    const upgraded = getRow(await scan({ upgraded: true }, ZERO32));
    assert.deepEqual([upgraded.status, upgraded.transactions], ["blocked", []]);
    assert.match(upgraded.reason, /has been upgraded/);

    const reserveMismatch = getRow(await scan({}, word(1)));
    assert.deepEqual([reserveMismatch.status, reserveMismatch.transactions], ["blocked", []]);
    assert.match(reserveMismatch.reason, /scanned PQ reserve disagrees/);
  });

  test("an empty export proves nothing", () => {
    const [row] = catchUp([{ chain_id: 17000, logs: [] }, signed]).chains;
    assert.deepEqual([row.status, row.deployed, row.transactions], ["unknown", null, []]);
    assert.equal(catchUp([{ chain_id: 17000, logs: [] }, signed], "17000").chains[0].status, "lagging");
  });

  test("documents that cannot be trusted are refused", () => {
    const [first, second] = deliveryLogs;
    const refused = (documents, expected, absent) =>
      assert.throws(() => catchUp(documents, absent), code(expected), JSON.stringify(documents).slice(0, 80));
    refused([], "bad-json");
    refused([1], "bad-json");
    refused([{ schema: "other" }], "unknown-schema");
    refused([{ chain_id: 0, logs: [] }], "out-of-range");
    refused([{ chain_id: "0x1", logs: [] }], "bad-number");
    refused([{ chain_id: 1, logs: [], extra: 1 }], "unknown-field");
    refused([arbitrum([{ ...first, removed: true }])], "bad-log");
    refused([arbitrum([{ ...first, topics: [first.topics[0], ZERO32] }])], "bad-log");
    refused([arbitrum([{ ...first, data: "0x" + "ff".repeat(32 * 11) }])], "bad-log");
    refused([arbitrum([{ ...second, data: "0x00" }])], "bad-log");
    refused([arbitrum([first, { ...second, address: IMPLEMENTATION }])], "other-account");
    refused([{ ...arbitrum(), account: IMPLEMENTATION }], "other-account");
    refused([arbitrum(), arbitrum([{ ...first, blockHash: word(1) }])], "conflicting-logs");
    refused([arbitrum([deliveryLogs[7], { ...deliveryLogs[5], logIndex: "0xff" }]), signed], "conflicting-logs");
    refused([{ birth: BIRTH, account_calldata: origin.replace_a.input }], "ambiguous");
    refused([arbitrum(), signed], "ambiguous", "421614");
    refused([signed], "bad-number", "17000; 1");
    // Two overlapping exports of one chain are fine.
    assert.equal(catchUp([arbitrum(), arbitrum(deliveryLogs.slice(3)), signed]).chains[0].status, "current");
  });

  test("several files become one list", () => {
    const joined = glaux.joinDocuments(["", JSON.stringify([ethereum, signed]), JSON.stringify(arbitrum())]);
    assert.deepEqual(JSON.parse(joined), [ethereum, signed, arbitrum()]);
    assert.throws(() => glaux.joinDocuments(["{"]), code("bad-json"));
  });

  test("the page lists the chains and the transactions", async () => {
    const get = mockPage();
    get("catch-up-data").value = JSON.stringify([ethereum, signed]);
    get("absent-chains").value = "17000";
    get("catch-up-form").dispatchEvent(new Event("submit"));
    await new Promise((resolve) => setImmediate(resolve));
    const text = textOf(get("catch-up-output"));
    assert.match(text, /Ethereum Sepolia \(11155111\) update 2, PQ epoch 0 UP TO DATE/);
    assert.match(text, /chain 17000 \(17000\) not deployed LAGGING/);
    assert.match(text, /Transaction 2 of 2: apply update 2/);
    assert.match(text, /sends to the recorded testnets only/);
  });
});

describe("encrypted backups", () => {
  const PASSPHRASE = "κλειδί 🗝 backup";
  const KEY = Buffer.alloc(32, 0x11);
  const PLAINTEXT = repoFile("docs/proofs/issue-46/birth.json");

  const seal = (plaintext = PLAINTEXT, options) => sealBackup(plaintext, { passphrase: PASSPHRASE, ...options });
  const open = (backup, secret = PASSPHRASE, options) =>
    glaux.decryptBackup(typeof backup === "string" ? backup : JSON.stringify(backup), secret, options);
  const flip = (hex) => `0x${hex[2] === "f" ? "0" : "f"}${hex.slice(3)}`;
  /** The error has the code and repeats nothing that was inside the backup. */
  const redacted = (expected) => (error) => {
    assert.doesNotMatch(`${error.message} ${error.stack}`, /marker|0x[0-9a-f]{8}/);
    assert.equal(error.cause, undefined);
    return code(expected)(error);
  };

  test("the format is the one the SDK writes", () => {
    const sdk = repoFile("sdk/src/recovery/backup.ts");
    assert.ok(sdk.includes(`export const ENCRYPTED_BACKUP_SCHEMA = "${glaux.BACKUP_SCHEMA}";`));
    for (const line of [
      "encode(`${ENCRYPTED_BACKUP_SCHEMA}:${account}`)",
      'name: "AES-GCM", tagLength: 128',
      'name: "PBKDF2", hash: "SHA-256"',
      'material, { name: "AES-GCM", length: 256 }',
      'assertHex(fields.iv, "iv", 12)',
      'assertHex(fields.salt, "salt", 16)',
      "MIN_ITERATIONS = 100_000;",
      "MAX_ITERATIONS = 10_000_000;",
    ]) assert.ok(sdk.includes(line), line);
  });

  test("a passphrase opens the backup and the descriptor goes straight to the planner", async () => {
    // 600,000 iterations are the default of the SDK.
    for (const backup of [seal(), seal(PLAINTEXT, { iterations: 600_000 })]) {
      const opened = await open(backup);
      assert.deepEqual(opened, { account: ACCOUNT, text: PLAINTEXT });
      const { steps } = glaux.planTransactions(glaux.parsePackage(opened.text), freshTarget());
      assert.deepEqual(steps.map((step) => step.data), [origin.birth.input]);
    }
    assert.deepEqual(await open(JSON.stringify(seal(), null, 2) + "\n"), { account: ACCOUNT, text: PLAINTEXT });
  });

  test("a raw AES key opens the backup it sealed", async () => {
    const backup = seal(PLAINTEXT, { key: KEY });
    assert.equal((await open(backup, new Uint8Array(KEY))).text, PLAINTEXT);
    const otherRealmKey = vm.runInNewContext("new Uint8Array(32).fill(17)");
    assert.equal((await glaux.decryptBackup(backup, otherRealmKey)).text, PLAINTEXT);
    assert.deepEqual(KEY, Buffer.alloc(32, 0x11));
    await assert.rejects(open(backup, new Uint8Array(32)), redacted("backup-authentication"));
    for (const secret of [PASSPHRASE, "0x" + KEY.toString("hex"), new Uint8Array(31), null]) {
      await assert.rejects(open(backup, secret), redacted("raw-key"));
    }
  });

  test("PBKDF2 uses the complete Unicode passphrase with embedded whitespace", async () => {
    const passphrase = " \t\r\n" + PASSPHRASE.repeat(1024) + "\u0000 ";
    const backup = seal(PLAINTEXT, { passphrase, iterations: 10_000_000 });
    assert.equal((await open(backup, passphrase)).text, PLAINTEXT);
  });

  // The SDK vector includes a ligature that NFKD expands and NFD preserves.
  const nfc = "Caf\u00e9 \ufb01reflies orbit the harbor";
  const nfd = nfc.normalize("NFD");
  const nfkd = nfc.normalize("NFKD");

  test("NFKD backups open with NFC, NFD and NFKD spellings", async () => {
    const backup = seal(PLAINTEXT, { passphrase: nfkd });
    for (const entered of [nfc, nfd, nfkd]) {
      assert.deepEqual(await open(backup, entered), { account: ACCOUNT, text: PLAINTEXT });
    }
  });

  test("legacy NFD backups open with the exact original spelling", async () => {
    const backup = seal(PLAINTEXT, { passphrase: nfd });
    assert.deepEqual(await open(backup, nfd), { account: ACCOUNT, text: PLAINTEXT });
  });

  test("legacy NFC backups open with the NFD spelling", async () => {
    const backup = seal(PLAINTEXT, { passphrase: nfc });
    assert.deepEqual(await open(backup, nfd), { account: ACCOUNT, text: PLAINTEXT });
  });

  test("NFKD backups reject an NFC passphrase with an extra space", async () => {
    const backup = seal(PLAINTEXT, { passphrase: nfkd });
    await assert.rejects(open(backup, nfc + " "), redacted("backup-authentication"));
  });

  test("a wrong passphrase or any changed field opens nothing", async () => {
    const backup = seal();
    await assert.rejects(open(backup, PASSPHRASE + " "), redacted("backup-authentication"));
    const end = backup.ciphertext.slice(-1) === "0" ? "1" : "0";
    for (const change of [
      { ciphertext: flip(backup.ciphertext) },
      { ciphertext: backup.ciphertext.slice(0, -1) + end },
      { ciphertext: backup.ciphertext.slice(0, -2) },
      { iv: flip(backup.iv) },
      { salt: flip(backup.salt) },
      { iterations: 100_001 },
      { account: IMPLEMENTATION },
    ]) {
      await assert.rejects(open({ ...backup, ...change }), redacted("backup-authentication"), JSON.stringify(change).slice(0, 40));
    }
  });

  test("a descriptor of another account than the authenticated one is refused", async () => {
    await assert.rejects(open(seal(PLAINTEXT, { account: IMPLEMENTATION })), redacted("other-account"));
  });

  test("errors about the content repeat nothing from it", async () => {
    const changed = (more) => JSON.stringify({ ...birthDescriptor, ...more });
    for (const plaintext of [
      '{"private-marker":0}',
      "private-marker",
      BIRTH,
      changed({ "private-marker": 1 }),
      changed({ protocol_version: "private-marker" }),
      changed({ account: IMPLEMENTATION }),
      changed({ updates: [{ update_nonce: 1, op: "private-marker", block_bytes: BLOCK_1, published_on: [] }] }),
      JSON.stringify({ birth: BIRTH, blocks: [] }),
      PLAINTEXT.replace('"updates"', '"private-marker": 1, "private-marker": 2, "updates"'),
      PLAINTEXT.replace('"updates": []', '"updates": [{ "update_nonce": 1.0 }]'),
      "\ufeff" + PLAINTEXT,
    ]) {
      await assert.rejects(open(seal(plaintext, { key: KEY }), new Uint8Array(KEY)), redacted("bad-backup"), plaintext.slice(0, 40));
    }
  });

  test("authenticated plaintext follows the SDK field types, casing and snapshot replay", async () => {
    const snapshot = {
      chain_id: Number.MAX_SAFE_INTEGER, block_number: Number.MAX_SAFE_INTEGER, block_hash: word(1),
      update_nonce: 0, pq_epoch: 0, commitment: BIRTH_C, pq_root: ZERO32, mode_pq: false,
    };
    const descriptor = (snapshots) => JSON.stringify({ ...birthDescriptor, snapshots });
    const openRaw = (text) => open(seal(text, { key: KEY }), new Uint8Array(KEY));
    assert.equal((await openRaw(descriptor([snapshot]))).text, descriptor([snapshot]));
    for (const text of [
      descriptor([{ ...snapshot, chain_id: String(snapshot.chain_id) }]),
      descriptor([{ ...snapshot, block_number: Number.MAX_SAFE_INTEGER + 1 }]),
      descriptor([{ ...snapshot, commitment: "0x" + BIRTH_C.slice(2).toUpperCase() }]),
      descriptor([{ ...snapshot, commitment: word(99) }]),
      descriptor([{ ...snapshot, update_nonce: 1 }]),
      descriptor([snapshot, { ...snapshot, block_hash: word(2) }]),
      PLAINTEXT.replace(ACCOUNT, glaux.checksumAddress(ACCOUNT)),
    ]) await assert.rejects(openRaw(text), redacted("bad-backup"));
  });

  test("malformed files are refused before any key is derived", async () => {
    const backup = seal();
    const { salt, ...unsalted } = backup;
    const text = JSON.stringify(backup);
    for (const invalid of [
      { ...backup, version: 2 }, { ...backup, version: "1" }, { ...backup, schema: "other" }, { ...backup, extra: true },
      { ...backup, iv: "0x" }, { ...backup, iv: "0x" + "AA".repeat(12) }, { ...backup, ciphertext: "0x01" },
      { ...backup, kdf: "unknown" }, { ...backup, kdf: "raw-aes256-gcm" }, unsalted, { ...backup, salt: "0x00" },
      { ...backup, iterations: 99_999 }, { ...backup, iterations: 10_000_001 }, { ...backup, iterations: "100000" },
      text.replace('"version":1,', '"version":0,"version":1,'), text.replace('"version":1,', '"version":1.0,'),
      text.replace('"version":1,', '"versi\\u006fn":0,"version":1,'),
      text.replace('"version":1,', '"__proto__":{},"version":1,'),
      text.replace('"iterations":100000', '"iterations":1e5'), text + "!", "{", "[]",
    ]) {
      // Without WebCrypto a well-formed file ends in "no-webcrypto", so another code shows that the file was refused.
      await assert.rejects(open(invalid, PASSPHRASE, { crypto: {} }), (error) => {
        assert.ok(error instanceof glaux.InputError, String(error?.stack));
        assert.notEqual(error.code, "no-webcrypto", JSON.stringify(invalid).slice(0, 120));
        return true;
      });
    }
    await assert.rejects(open(backup, PASSPHRASE, { crypto: {} }), code("no-webcrypto"));
    await assert.rejects(open({ ...backup, "private-marker": 0 }), redacted("unknown-field"));
    await assert.rejects(open(backup, PASSPHRASE, {
      crypto: { subtle: { importKey: async () => { throw new Error("private-marker"); } } },
    }), redacted("backup-key"));
    for (const iv of ["AAAAAAAAAAAAAAAA", "AAAAAAAAAAAAAA==", "AAAAAAAAAAAAAA-_", backup.iv + "\n"]) {
      await assert.rejects(open({ ...backup, iv }), code(iv.startsWith("0x") ? "bad-length" : "not-hex"));
    }
    for (const missing of ["", null, new Uint8Array(32)]) await assert.rejects(open(backup, missing), code("missing-passphrase"));
    await assert.rejects(open(backup, "\ud800"), code("bad-passphrase"));
  });

  test("panels that need plain data say that the backup is encrypted", () => {
    const text = JSON.stringify(seal(PLAINTEXT, { key: KEY }));
    assert.equal(glaux.isEncryptedBackup(text), true);
    assert.equal(glaux.isEncryptedBackup(text.replace("glaux.encrypted", "glaux.\\u0065ncrypted")), true);
    for (const other of [undefined, "", PLAINTEXT, "{", `"${glaux.BACKUP_SCHEMA}"`, JSON.stringify({ note: glaux.BACKUP_SCHEMA })]) {
      assert.equal(glaux.isEncryptedBackup(other), false);
    }
    assert.throws(() => glaux.parsePackage(text), code("encrypted-backup"));
    assert.throws(() => glaux.planCatchUp(text), code("encrypted-backup"));
  });

  test("the page opens a backup file without a single request", async (t) => {
    const fetch = t.mock.method(globalThis, "fetch", async () => {
      throw new Error("no request is expected");
    });
    const get = mockPage();
    const text = JSON.stringify(seal());
    const load = async (content) => {
      get("package-file").files = [{ size: content.length, text: async () => content }];
      get("package-file").dispatchEvent(new Event("change"));
      await new Promise((resolve) => setImmediate(resolve));
    };
    const submit = async (passphrase) => {
      get("backup-passphrase").value = passphrase;
      get("plan-form").dispatchEvent(new Event("submit"));
      return settled(get("plan-output"));
    };
    await load(PLAINTEXT);
    assert.equal(get("backup").hidden, true);
    await load(text);
    assert.equal(get("backup").hidden, false);

    assert.match(await submit("wrong"), /wrong passphrase, or the file was changed/);
    assert.deepEqual([get("package").value, get("backup").hidden], [text, false]);

    assert.match(await submit(PASSPHRASE), /Backup decrypted/);
    assert.equal(get("package").value, PLAINTEXT);
    assert.deepEqual([get("backup").hidden, get("backup-passphrase").value], [true, ""]);
    get("catch-up-data").value = "";
    findText(get("plan-output"), "Add to panel 5").click();
    assert.deepEqual(JSON.parse(get("catch-up-data").value), [birthDescriptor]);
    assert.equal(fetch.mock.callCount(), 0);

    // Other data hides the field and clears what was typed.
    await load(text);
    get("backup-passphrase").value = PASSPHRASE;
    get("package").value = BIRTH;
    get("package").dispatchEvent(new Event("input"));
    assert.deepEqual([get("backup").hidden, get("backup-passphrase").value], [true, ""]);
  });

  test("data that arrives during decryption is not overwritten", async () => {
    const get = mockPage();
    get("package").value = JSON.stringify(seal());
    get("backup-passphrase").value = PASSPHRASE;
    get("plan-form").dispatchEvent(new Event("submit"));
    get("package").value = BIRTH;
    get("package").dispatchEvent(new Event("input"));
    await open(seal());
    await new Promise((resolve) => setTimeout(resolve, 50));
    assert.equal(get("package").value, BIRTH);
    assert.deepEqual(get("plan-output").children, []);
  });

  test("passphrase edits, file changes and reset discard pending decryption, and duplicate submits do not restart it", async (t) => {
    const decrypt = t.mock.method(glaux, "decryptBackup", () => {});
    for (const change of ["input", "file", "reset"]) {
      let finish;
      decrypt.mock.mockImplementation(() => new Promise((resolve) => (finish = resolve)));
      const get = mockPage();
      const submit = () => get("plan-form").dispatchEvent(new Event("submit"));
      const backup = JSON.stringify(seal());
      get("package").value = backup;
      get("package").dispatchEvent(new Event("input"));
      get("backup-passphrase").value = PASSPHRASE;
      const before = decrypt.mock.callCount();
      submit();
      submit();
      assert.equal(decrypt.mock.callCount(), before + 1);
      let expected = backup;
      if (change === "reset") {
        get("plan-form").dispatchEvent(new Event("reset"));
        get("package").value = "";
        expected = "";
      } else if (change === "file") {
        get("package-file").files = [{ size: BIRTH.length, text: async () => BIRTH }];
        get("package-file").dispatchEvent(new Event("change"));
        expected = BIRTH;
      } else {
        get("backup-passphrase").value = "changed";
        get("backup-passphrase").dispatchEvent(new Event("input"));
      }
      finish({ account: ACCOUNT, text: PLAINTEXT });
      await new Promise((resolve) => setImmediate(resolve));
      assert.equal(get("package").value, expected);
      assert.deepEqual(get("plan-output").children, []);
      assert.equal(get("backup-passphrase").value, change === "input" ? "changed" : "");
    }
  });

  test("only the latest file read can replace panel 3", async () => {
    const get = mockPage();
    const load = () => {
      let finish;
      const input = get("package-file");
      input.files = [{ size: 20, text: () => new Promise((resolve) => (finish = resolve)) }];
      input.dispatchEvent(new Event("change"));
      return finish;
    };
    const older = load();
    const newer = load();
    newer(BIRTH);
    await settled(get("plan-output"));
    older(PLAINTEXT);
    await new Promise((resolve) => setImmediate(resolve));
    assert.equal(get("package").value, BIRTH);
    const pending = load();
    get("package").value = "";
    get("package").dispatchEvent(new Event("input"));
    pending(PLAINTEXT);
    await new Promise((resolve) => setImmediate(resolve));
    assert.equal(get("package").value, "");
  });
});

describe("merged descriptor export", () => {
  const views = accountViews(stateWord({ commitment: FINAL_C, nonce: 1, updateNonce: 2 }));
  const scan = (logs = ORIGIN_LOGS) =>
    glaux.scanHistory(rpcFor(mockNode({ views, logs })), { address: ACCOUNT, fromBlock: FIRST });

  test("one descriptor is written byte for byte as the repository stores it", () => {
    const stored = repoFile("docs/proofs/issue-46/birth.json");
    assert.equal(glaux.serializeDescriptor(birthDescriptor), stored);
    assert.equal(glaux.serializeDescriptor(Object.fromEntries(Object.entries(birthDescriptor).reverse())), stored);
    assert.equal(glaux.mergeDescriptor(stored).text, stored);
    assert.equal(merge([{ birth: BIRTH }]).text, stored);
    assert.throws(() => glaux.serializeDescriptor({ birth: BIRTH }), code("unknown-schema"));
    assert.throws(() => glaux.serializeDescriptor({ ...birthDescriptor, extra: 1 }), code("unknown-field"));
  });

  test("a stale backup and a scan give one descriptor with the whole history", async () => {
    const bundle = await scan();
    const merged = merge([birthDescriptor, bundle]);
    assert.equal(merged.text, canonicalText(bundle.descriptor));
    assert.deepEqual([merged.account, merged.notes], [ACCOUNT, []]);
    assert.equal(glaux.mergeDescriptor(merged.text).text, merged.text);
    const { steps } = glaux.planTransactions(glaux.parsePackage(merged.text), freshTarget(), { spend: glaux.parseSpend(SPEND) });
    assert.equal(steps[0].data, lagging.delivery.input);
  });

  test("a scan that starts after the birth completes a stale backup", async () => {
    const bundle = await scan(ORIGIN_LOGS.slice(1));
    assert.equal(bundle.descriptor, null);
    const descriptor = JSON.parse(merge([birthDescriptor, bundle]).text);
    assert.deepEqual(descriptor.birth, birthDescriptor.birth);
    assert.deepEqual(descriptor.updates, bundle.updates);
    assert.equal(glaux.parsePackage(JSON.stringify(descriptor)).headCommitment, FINAL_C);
  });

  test("gaps, conflicts and contradicting anchors are refused", async () => {
    const { descriptor } = await scan();
    const logs = { chain_id: 11155111, logs: ORIGIN_STEPS.flatMap((step) => step.receipt.logs) };
    assert.throws(() => merge([birthDescriptor, logs]), code("incomplete-history"));
    assert.throws(() => merge([logs]), code("incomplete-history"));
    const moved = structuredClone(descriptor);
    moved.updates[0].published_on[0].tx_hash = word(1);
    assert.throws(() => merge([descriptor, moved]), code("conflicting-logs"));
    // The plan does not use the anchors, so it is not affected.
    assert.equal(catchUp([descriptor, moved]).stopped, null);
  });

  test("a scan with an unknown newer reserve cannot produce a complete descriptor", async () => {
    const node = mockNode({ logs: [], views: accountViews(stateWord({ commitment: BIRTH_C }), word(99)) });
    const bundle = await glaux.scanHistory(rpcFor(node), { address: ACCOUNT, fromBlock: FIRST });
    assert.throws(() => merge([birthDescriptor, bundle]), code("incomplete-history"));
  });

  test("two copies of a birth may differ only in the s form of a P-256 signature", () => {
    assert.equal(glaux.decodeBirth(BIRTH).curveKeys[0].kind, 1);
    // Key count, slot hashes, PQ epoch, PQ key IDs, salt, then the kind, key and r of the first signature.
    const sAt = 2 + 2 * (1 + 4 * 32 + 4 + 4 * 32 + 32 + 1 + 64 + 32);
    const withS = (s) => BIRTH.slice(0, sAt) + s.slice(2) + BIRTH.slice(sAt + 64);
    const order = 0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551n;
    const twin = withS(word(order - BigInt("0x" + BIRTH.slice(sAt, sAt + 64))));
    assert.notEqual(twin, BIRTH);
    assert.equal(JSON.parse(merge([{ birth: BIRTH }, { birth: twin }]).text).birth.segment_bytes, BIRTH);
    assert.equal(JSON.parse(merge([{ birth: twin }, { birth: BIRTH }]).text).birth.segment_bytes, twin);
    assert.throws(() => merge([{ birth: BIRTH }, { birth: withS(word(5)) }]), code("commitment-mismatch"));
  });

  test("the page saves the merged descriptor", async () => {
    const blobs = [];
    const URL = { createObjectURL: (blob) => `blob:${blobs.push(blob)}`, revokeObjectURL() {} };
    const get = mockPage({ URL, Blob, setTimeout() {} });
    const bundle = await scan();
    const show = async (documents) => {
      get("catch-up-data").value = JSON.stringify(documents);
      get("absent-chains").value = "";
      get("catch-up-form").dispatchEvent(new Event("submit"));
      await settled(get("catch-up-output"));
      return findText(get("catch-up-output"), "Download merged descriptor");
    };
    (await show([birthDescriptor, bundle])).click();
    assert.equal(blobs.length, 1);
    assert.equal(await blobs[0].text(), canonicalText(bundle.descriptor));
    assert.match(textOf(get("catch-up-output")), /Merged descriptor saved\. It is not encrypted/);
    // Without a whole history there is nothing to save.
    assert.equal(await show([{ ...bundle, descriptor: null, complete: false, birth: null }]), undefined);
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
    const requests = [];
    const good = await glaux.simulate(rpcFor(node((method) => (method === "eth_call" ? "0x" : "0x5208")), { requests }), step);
    assert.deepEqual(good, { ok: true, gas: 21000n });
    assert.equal(requests.find(({ method }) => method === "eth_estimateGas").params.length, 1);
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
    eth_call: "0x",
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
      // The signing journal is the one thing the page stores.
      if (name !== "signing") assert.doesNotMatch(source, /localStorage|sessionStorage|indexedDB/, name);
    }
    for (const name of ["digest", "signing", "handoff", "qr", "sha256", "capsule"]) {
      const source = appFile(`lib/${name}.js`);
      assert.doesNotMatch(source, /\b(?:fetch|XMLHttpRequest|WebSocket|EventSource|sendBeacon|createRpc|sessionStorage|indexedDB)\b/, name);
      if (name !== "signing") assert.doesNotMatch(source, /\blocalStorage\b/, name);
    }
    for (const name of ["signing", "handoff", "qr", "sha256", "capsule"]) assert.ok(library.includes(name), name);
    assert.equal(library.at(-1), "ui");
  });

  test("opening a backup, checking a capsule and merging descriptors cannot reach the network or storage", () => {
    for (const name of ["backup", "descriptor", "multichain", "sha256", "capsule"]) {
      const source = appFile(`lib/${name}.js`);
      assert.doesNotMatch(source, /fetch|XMLHttpRequest|WebSocket|EventSource|sendBeacon|createRpc|localStorage|sessionStorage|indexedDB/, name);
    }
    const input = html.match(/<input\s+id="backup-passphrase"[^>]*>/)[0];
    assert.match(input, /type="password"/);
    assert.match(input, /autocomplete="off"/);
    assert.match(html, /<div id="backup" hidden>/);
    assert.match(html, /Never type a wallet seed phrase or a private key here/);
  });

  test("shows the warning", () => {
    const warning = "Unaudited research software — testnets only; do not use with real funds.";
    assert.ok(html.includes(warning));
    assert.ok(appFile("README.md").split("\n").slice(0, 4).includes("> " + warning));
  });

  test("changing the account or block range clears results tied to the previous input", () => {
    const get = mockPage();
    const tied = { account: "plan-output", "chain-id": "probe-output", "rpc-url": "verify-output", "absent-chains": "catch-up-output" };
    for (const id of ["account", "from-block", "to-block", "chunk-size", "chain-id", "rpc-url", "absent-chains"]) {
      const output = get(tied[id] ?? "scan-output");
      output.replaceChildren("previous result");
      get(id).dispatchEvent(new Event("input"));
      assert.deepEqual(output.children, [], id);
    }
  });

  test("the chain ID is asked for only on a custom chain", () => {
    const get = mockPage();
    const choose = (key) => {
      get("chain").value = key;
      get("chain").dispatchEvent(new Event("change"));
      return [get("custom-chain").hidden, get("chain-id").required, get("rpc-url").value];
    };
    assert.deepEqual(choose("base-sepolia"), [true, false, "https://sepolia.base.org"]);
    assert.deepEqual(choose("custom"), [false, true, ""]);
  });

  test("every element the script uses is on the page", () => {
    const ids = new Set([...html.matchAll(/\bid="([\w-]+)"/g)].map((match) => match[1]));
    const used = [...ui.matchAll(/\$\("([\w-]+)"\)/g)].map((match) => match[1]);
    assert.ok(used.length > 10);
    for (const id of used) assert.ok(ids.has(id), id);
  });

  test("a page opened from disk loads the same files in the same order", () => {
    assert.deepEqual(library.slice(library.indexOf("codec"), library.indexOf("planner") + 1), ["codec", "digest", "signing", "planner"]);
    const loaded = [];
    const listeners = new Map();
    const element = () => ({ addEventListener(type, handler) {
      if (type === "load") listeners.set(this, handler);
    } });
    const document = { createElement: element, head: { append: (script) => loaded.push(script) } };
    const context = vm.createContext({ document, location: { protocol: "file:" }, TextEncoder, TextDecoder, Uint8Array, URL });
    vm.runInContext(appFile("lib/start.js"), context);
    assert.deepEqual(loaded.map(({ src }) => src), library.map((name) => `./lib/${name}.js`));
    assert.ok(loaded.every((script) => script.async === false));
    for (const script of loaded) vm.runInContext(appFile(script.src), context);
    assert.equal(typeof context.GlauxRecovery.decryptBackup, "function");
    assert.equal(typeof context.GlauxRecovery.mergeDescriptor, "function");
    let started = false;
    context.GlauxRecovery.startUi = (root) => { started = root === document; };
    listeners.get(loaded.at(-1))();
    assert.equal(started, true);
  });
});

// ------------------------------------------------------------------ signing: test wallets and passkeys
// Signatures are made with the curves of Node, not with code of the app.

const K1_N = 0xfffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141n;
const P256_ORDER = 0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551n;
const P256_FIELD = 0xffffffff00000001000000000000000000000000ffffffffffffffffffffffffn;

function powMod(base, exponent, m) {
  let result = 1n;
  for (let b = base % m, e = exponent; e > 0n; e >>= 1n, b = (b * b) % m) if (e & 1n) result = (result * b) % m;
  return result;
}

function walletKey(name) {
  const secret = BigInt(glaux.keccakText(name)) % K1_N;
  const multiple = (scalar) => {
    const ecdh = createECDH("secp256k1");
    ecdh.setPrivateKey(Buffer.from(word(scalar).slice(2), "hex"));
    return ecdh.getPublicKey();
  };
  const address = "0x" + glaux.keccakHex("0x" + multiple(secret).subarray(1).toString("hex")).slice(26);
  const sign = (digest) => {
    const k = BigInt(glaux.keccakText(name + digest)) % K1_N;
    const point = multiple(k);
    const r = BigInt("0x" + point.subarray(1, 33).toString("hex")) % K1_N;
    const s = (powMod(k, K1_N - 2n, K1_N) * ((BigInt(digest) + r * secret) % K1_N)) % K1_N;
    return { r, s, parity: point[64] & 1 };
  };
  return { address, sign };
}

const signatureHex = ({ r, s, parity }, v = 27 + parity) => glaux.concatHex(word(r), word(s), glaux.uintHex(v, 1));

/** What a wallet derives from an eth_signTypedData_v4 payload. */
function walletDigest({ types, primaryType, domain, message }) {
  const structHash = (type, value) => {
    const members = types[type];
    const encoded = `${type}(${members.map((member) => `${member.type} ${member.name}`).join(",")})`;
    const words = members.map(({ name, type: memberType }) => {
      if (memberType === "string") return glaux.keccakText(value[name]);
      return memberType === "bytes32" ? value[name] : word(BigInt(value[name]));
    });
    return glaux.keccakHex(glaux.concatHex(glaux.keccakText(encoded), ...words));
  };
  return glaux.keccakHex(glaux.concatHex("0x1901", structHash("EIP712Domain", domain), structHash(primaryType, message)));
}

function mockWallet(keys, { chainId = 421614 } = {}) {
  const requests = [];
  const request = async ({ method, params }) => {
    requests.push({ method, params });
    if (method === "eth_requestAccounts") return keys.map((key) => key.address);
    if (method === "eth_chainId") return glaux.quantity(chainId);
    assert.equal(method, "eth_signTypedData_v4");
    const [signer, json] = params;
    const key = keys.find((item) => glaux.checksumAddress(item.address) === signer);
    assert.ok(key, `the wallet does not hold ${signer}`);
    return signatureHex(key.sign(walletDigest(JSON.parse(json))));
  };
  return { requests, request };
}
const signRequests = (wallet) => wallet.requests.filter(({ method }) => method === "eth_signTypedData_v4");

const derInteger = (value) => {
  let hex = value.toString(16);
  if (hex.length % 2) hex = "0" + hex;
  if (parseInt(hex.slice(0, 2), 16) >= 0x80) hex = "00" + hex;
  return "02" + (hex.length / 2).toString(16).padStart(2, "0") + hex;
};
const derSignature = (r, s) => {
  const body = derInteger(r) + derInteger(s);
  return "30" + (body.length / 2).toString(16).padStart(2, "0") + body;
};

function passkey() {
  const { publicKey, privateKey } = generateKeyPairSync("ec", { namedCurve: "prime256v1" });
  const { x, y } = publicKey.export({ format: "jwk" });
  const key = "0x" + [x, y].map((part) => Buffer.from(part, "base64url").toString("hex")).join("");
  return { id: "0x" + randomBytes(16).toString("hex"), key, privateKey };
}

/** navigator.credentials, with `keys` as its passkeys. */
function mockPasskeys(keys, {
  flags = 0x05, length = 37, rpId = "localhost", clientData = (json) => json,
} = {}) {
  const requests = [];
  const get = async ({ publicKey }) => {
    requests.push(publicKey);
    const wanted = publicKey.allowCredentials && "0x" + Buffer.from(publicKey.allowCredentials[0].id).toString("hex");
    const { privateKey } = keys.find((item) => !wanted || item.id === wanted);
    const authenticatorData = Buffer.alloc(length);
    createHash("sha256").update(rpId).digest().copy(authenticatorData);
    authenticatorData[32] = flags;
    const challenge = Buffer.from(publicKey.challenge).toString("base64url");
    const clientDataJSON = Buffer.from(clientData(
      `{"type":"webauthn.get","challenge":"${challenge}","origin":"https://localhost","crossOrigin":false}`, challenge,
    ));
    const message = Buffer.concat([authenticatorData, createHash("sha256").update(clientDataJSON).digest()]);
    const raw = nodeSign("sha256", message, { key: privateKey, dsaEncoding: "ieee-p1363" }).toString("hex");
    const r = BigInt("0x" + raw.slice(0, 64));
    const s = BigInt("0x" + raw.slice(64));
    return { response: { authenticatorData, clientDataJSON, signature: Buffer.from(derSignature(r, s), "hex") } };
  };
  return { requests, get };
}

function memoryStorage() {
  const items = new Map();
  return { items, getItem: (name) => (items.has(name) ? items.get(name) : null), setItem: (name, value) => items.set(name, value) };
}

function memoryLocks() {
  const pending = new Map();
  const held = new Set();
  return {
    held,
    async request(name, _options, work) {
      const previous = pending.get(name);
      let release;
      const turn = new Promise((resolve) => { release = resolve; });
      pending.set(name, turn);
      await previous;
      held.add(name);
      try {
        return await work();
      } finally {
        held.delete(name);
        if (pending.get(name) === turn) pending.delete(name);
        release();
      }
    },
  };
}

const SECURE = {
  isSecureContext: true,
  location: { protocol: "https:", hostname: "localhost" },
  navigator: { locks: memoryLocks() },
};

/** A birth segment for `keys`. Its signatures are filler: the app does not check them. */
function birthOf(keys) {
  const filler = (keyKind) =>
    glaux.concatHex(keyKind === 2 ? "0x25" + "05".repeat(37) + "00027b7d" : "0x", word(1), word(2));
  return glaux.concatHex(
    glaux.uintHex(keys.length, 1),
    ...keys.map((item) => glaux.slotHash(item.kind, item.key)),
    "0x00000000", ZERO32, ZERO32, ZERO32, ZERO32, ZERO32,
    ...keys.map((item) => glaux.concatHex(glaux.uintHex(item.kind, 1), item.key, filler(item.kind))),
  );
}

/** Seat 0 is lost. Seats 1 (a wallet) and 2 (a passkey) survive. */
function survivors() {
  const wallet = walletKey("seat 1");
  const phone = passkey();
  const birth = birthOf([
    { kind: 3, key: "0x" + "11".repeat(20) },
    { kind: 4, key: wallet.address },
    { kind: 2, key: phone.key },
  ]);
  return { wallet, phone, birth };
}

const spendDraft = (birth, more = {}) =>
  glaux.draftSpend(glaux.parsePackage(birth), {
    voters: ["1", "2"], chainId: 421614, nonce: "0", validUntil: "2000000000", calls: "[]", ...more,
  });
const replaceDraft = (birth, more = {}) =>
  glaux.draftReplace(glaux.parsePackage(birth), {
    voters: ["1", "2"], index: "0", newKind: "4", newKey: walletKey("next").address, newSalt: word(1), ...more,
  });

describe("signing digests", () => {
  const vectors = (name) => repoJson(`test/vectors/digest/digest-${name}.json`).vectors;
  const seatSlot = (account) => glaux.slotHash(3, account);
  const wrapped = (account, hash) => glaux.keccakHex(glaux.concatHex("0x1900", account, hash));
  const vote = (account, digest, seat) =>
    wrapped(account, glaux.keccakHex(glaux.concatHex(
      glaux.keccakText("GlauxVote(bytes32 operationDigest,uint8 voterIndex,bytes32 voterSlotHash)"),
      digest, word(seat), seatSlot(account),
    )));

  test("the type strings are those of the contracts and the SDK", () => {
    const solidity = repoFile("src/lib/GlauxConstants.sol");
    for (const type of Object.values(glaux.TYPE_STRINGS)) assert.ok(solidity.includes(`"${type}"`), type);
    const sdk = repoFile("sdk/src/digests.ts");
    for (const line of [
      'const CONFIG_MEMBERS = "uint16 updateNonce,uint8 op,uint8 index,bytes32 subject,bytes32 newSalt";',
      'const VOTER_MEMBERS = "uint8 voterIndex,bytes32 voterSlotHash";',
      "GlauxConfig: fieldsOf(CONFIG_MEMBERS),",
      "GlauxConfigVote: fieldsOf(`${CONFIG_MEMBERS},${VOTER_MEMBERS}`),",
      "GlauxSpendVote: fieldsOf(`uint256 chainId,uint64 nonce,uint40 validUntil,bytes32 callsHash,${VOTER_MEMBERS}`),",
    ]) assert.ok(sdk.includes(line), line);
  });

  test("calls and domain match the shared vectors", () => {
    for (const { id, pre, expected } of vectors("call")) assert.equal(glaux.callHash(pre), expected.value, id);
    for (const { id, pre, expected } of vectors("calls")) assert.equal(glaux.callsHash(pre.calls), expected.value, id);
    for (const { id, pre, expected } of vectors("authorize")) {
      assert.equal(glaux.domainSeparator(pre.account), expected.domainSeparator, id);
      assert.equal(glaux.eip712TypedDigest(pre.account, pre.digest), expected.value, id);
    }
  });

  test("WebAuthn challenge and reconstructed client data match the shared vectors byte for byte", () => {
    for (const { id, pre, expected } of vectors("clientDataJson")) {
      const challenge = glaux.webAuthnChallengeBase64Url(pre.digest);
      assert.equal(challenge, Buffer.from(pre.digest.slice(2), "hex").toString("base64url"), id);
      const json = Buffer.from(expected.value.slice(2), "hex").toString("latin1");
      assert.ok(json.startsWith(`{"type":"webauthn.get","challenge":"${challenge}",`), id);
      assert.equal(glaux.bytesToHex(glaux.buildClientDataJson(pre.digest, pre.fields)), expected.value, id);
    }
  });

  for (const { id, pre, expected } of vectors("webauthnMessage").filter(({ id }) => !id.includes("/mut/"))) {
    test(id, async () => {
      const authenticatorData = glaux.hexToBytes(pre.authenticatorData);
      const clientDataJson = glaux.hexToBytes(pre.clientDataJson);
      assert.equal(await glaux.webAuthnMessageHashFromClientData(authenticatorData, clientDataJson, webcrypto), expected.value);
      // The empty and random raw vectors have no WebAuthn challenge to reconstruct.
      if (id.endsWith("/synthetic") || id.endsWith("/ad255")) {
        const match = /^\{"type":"webauthn\.get","challenge":"([A-Za-z0-9_-]{43})",/.exec(Buffer.from(clientDataJson).toString("latin1"));
        assert.ok(match);
        const digest = glaux.bytesToHex(Buffer.from(match[1], "base64url"));
        const fields = glaux.extractClientDataFields(clientDataJson, digest);
        assert.equal(await glaux.webAuthnMessageHash(digest, authenticatorData, fields, webcrypto), expected.value);
      }
    });
  }

  test("REPLACE: struct, account digest, votes and proof", () => {
    for (const [i, { id, pre, expected }] of vectors("config").entries()) {
      const fields = [pre.updateNonce, pre.op, pre.index, pre.subject, pre.newSalt];
      assert.equal(glaux.configStructHash(...fields), expected.structHash, id);
      assert.equal(glaux.configDigest(pre.account, ...fields), expected.value, id);
      const seat = i % 4;
      const ballot = glaux.configBallot(pre.account, ...fields);
      assert.equal(glaux.voterSigningHash(ballot, 2, seat, seatSlot(pre.account)), vote(pre.account, expected.value, seat), id);
      const message = {
        updateNonce: pre.updateNonce, op: pre.op, index: pre.index, subject: pre.subject, newSalt: pre.newSalt,
      };
      const { REPLACE, ADD, REMOVE } = glaux.OP;
      if ([REPLACE, ADD, REMOVE].includes(pre.op)) {
        const typed = glaux.buildEip712TypedData(pre.account, {
          primaryType: "GlauxConfigVote",
          message: { ...message, voterIndex: seat, voterSlotHash: seatSlot(pre.account) },
        });
        assert.equal(glaux.voterSigningHash(ballot, 4, seat, seatSlot(pre.account)), walletDigest(typed), id);
      }
      if ([REPLACE, ADD].includes(pre.op)) {
        const proof = glaux.buildEip712TypedData(pre.account, { primaryType: "GlauxConfig", message });
        assert.equal(glaux.proofSigningHash(pre.account, 4, expected.structHash), walletDigest(proof), id);
      }
      assert.equal(glaux.proofSigningHash(pre.account, 2, expected.structHash), expected.value, id);
    }
  });

  test("spend: struct, account digest and votes", () => {
    for (const [i, { id, pre, expected }] of vectors("spend").entries()) {
      const fields = [pre.chainId, pre.nonce, pre.validUntil, pre.callsHash];
      assert.equal(glaux.spendStructHash(...fields), expected.structHash, id);
      assert.equal(glaux.spendDigest(pre.account, ...fields), expected.value, id);
      const seat = i % 4;
      const ballot = glaux.spendBallot(pre.account, ...fields);
      assert.equal(glaux.voterSigningHash(ballot, 2, seat, seatSlot(pre.account)), vote(pre.account, expected.value, seat), id);
      const typed = glaux.buildEip712TypedData(pre.account, {
        primaryType: "GlauxSpendVote",
        message: {
          chainId: pre.chainId, nonce: pre.nonce, validUntil: pre.validUntil, callsHash: pre.callsHash,
          voterIndex: seat, voterSlotHash: seatSlot(pre.account),
        },
      });
      assert.equal(glaux.voterSigningHash(ballot, 4, seat, seatSlot(pre.account)), walletDigest(typed), id);
    }
  });

  test("votes that a chain accepted recover to the signing key", () => {
    const recovered = (signature, digest) => {
      const vs = BigInt("0x" + signature.slice(64));
      const r = BigInt("0x" + signature.slice(0, 64));
      return glaux.ecrecover(digest, r, vs & ((1n << 255n) - 1n), Number(vs >> 255n));
    };
    for (const [i, hex] of [BLOCK_1, BLOCK_2].entries()) {
      const block = glaux.decodeBlock(hex);
      const { i1, keys, slotHashes } = block.opening;
      assert.deepEqual(keys.map((item) => item.kind), [1, 3]);
      const ballot = glaux.configBallot(ACCOUNT, i + 1, block.op, block.index, block.subject, block.newSalt);
      // Behind X: the 64-byte signature of the first signing key, then this one.
      const at = 2 + 2 * (block.xAt + 32 + 64);
      assert.equal(recovered(hex.slice(at, at + 128), glaux.voterSigningHash(ballot, 3, i1, slotHashes[i1])), keys[1].key);
    }
    const spend = glaux.parseSpend(SPEND);
    const { i1, keys, slotHashes, x } = spend.opening;
    assert.equal(keys[1].kind, 3);
    const ballot = glaux.spendBallot(ACCOUNT, lagging.chainId, 0, spend.validUntil, glaux.callsHash(spend.calls));
    const at = SPEND.indexOf(x.slice(2)) + 64 + 128;
    assert.equal(recovered(SPEND.slice(at, at + 128), glaux.voterSigningHash(ballot, 3, i1, slotHashes[i1])), keys[1].key);
  });
});

describe("wallet signatures (kind 4)", () => {
  test("v of 0, 1, 27 and 28 and either s become the compact low-s form", () => {
    const key = walletKey("compact");
    const digest = glaux.keccakText("message");
    const signed = key.sign(digest);
    const flip = ({ r, s, parity }) => ({ r, s: K1_N - s, parity: parity ^ 1 });
    const low = signed.s > K1_N / 2n ? flip(signed) : signed;
    const compact = glaux.concatHex(word(low.r), word((BigInt(low.parity) << 255n) | low.s));
    for (const form of [low, flip(low)]) {
      for (const v of [form.parity, 27 + form.parity]) {
        const parsed = glaux.parseEthSignatureToCompact(signatureHex(form, v));
        assert.equal(parsed.compact, compact);
        assert.equal(glaux.ecrecover(digest, parsed.r, parsed.s, parsed.yParity), key.address);
      }
    }
  });

  test("out-of-range values are refused", () => {
    const good = { r: 1n, s: 1n, parity: 0 };
    for (const bad of [{ r: 0n }, { s: 0n }, { r: K1_N }, { s: K1_N }]) {
      assert.throws(() => glaux.parseEthSignatureToCompact(signatureHex({ ...good, ...bad })), code("bad-signature"));
    }
    for (const v of [2, 26, 29]) {
      assert.throws(() => glaux.parseEthSignatureToCompact(signatureHex(good, v)), code("bad-signature"));
    }
    assert.throws(() => glaux.parseEthSignatureToCompact(signatureHex(good).slice(0, -2)), code("bad-length"));
  });

  test("a valid digest above the curve order is accepted like on chain", () => {
    const key = walletKey("wallet digest above the order");
    const digest = word(K1_N + 1n);
    const { r, s, yParity } = glaux.parseEthSignatureToCompact(signatureHex(key.sign(digest)));
    assert.equal(glaux.ecrecover(digest, r, s, yParity), key.address);
  });

  test("a signature from another key is refused", async () => {
    const { wallet, phone, birth } = survivors();
    const impostor = { address: wallet.address, sign: walletKey("impostor").sign };
    const env = {
      context: SECURE, provider: mockWallet([impostor]), credentials: mockPasskeys([phone]),
      crypto: webcrypto, storage: memoryStorage(),
    };
    await assert.rejects(glaux.signDraft(spendDraft(birth), env), code("wrong-signer"));
  });
});

describe("passkey signatures (kind 2)", () => {
  const digest = glaux.keccakText("challenge");
  const challenge = Buffer.from(digest.slice(2), "hex").toString("base64url");
  const head = `{"type":"webauthn.get","challenge":"${challenge}",`;

  const vectors = repoJson("test/vectors/sig/sig-verify.json").vectors.filter(({ id }) => id.startsWith("sig-verify/kind2/"));
  assert.equal(vectors.length, 23);
  for (const { id, pre, expected } of vectors) {
    test(id, async () => {
      const { kind, authenticatorData, clientDataFields, word0, word1 } = pre.sig;
      const signature = { kind: Number(kind), authenticatorData, clientDataFields, r: word0, s: word1 };
      assert.equal(await glaux.verifyWebAuthnP256(pre.key, pre.digest, signature, webcrypto), expected.valid);
    });
  }

  test("DER is strict", () => {
    const parse = (hex) => glaux.parseDerEcdsaSignature(new Uint8Array(Buffer.from(hex, "hex")));
    assert.deepEqual(parse(derSignature(1n, P256_ORDER - 1n)), { r: 1n, s: P256_ORDER - 1n });
    for (const bad of [
      "", "308106020101020101", "300702810101020101", "3006020180020101", "300702020001020101",
      "300602010102010100", "300702010102010100",
      derSignature(0n, 1n), derSignature(1n, 0n),
      derSignature(P256_ORDER, 1n), derSignature(1n, P256_ORDER), derSignature(1n, P256_ORDER + 1n),
    ]) assert.throws(() => parse(bad), code("bad-signature"), bad);
  });

  test("client data must start exactly as the account rebuilds it", () => {
    const read = (text) => glaux.extractClientDataFields(new Uint8Array(Buffer.from(text)), digest);
    const good = `${head}"origin":"https://localhost"}`;
    assert.equal(Buffer.from(read(good).slice(2), "hex").toString(), '"origin":"https://localhost"');
    assert.equal(glaux.hexLength(read(`${head}${"a".repeat(1966)}}`)), 1966);
    for (const bad of [
      good.replace("webauthn.get", "webauthn.create"),
      good.replace(challenge, "A".repeat(43)),
      `{"challenge":"${challenge}","type":"webauthn.get","origin":"x"}`,
      good.slice(0, -1) + " ",
      `${head}${"a".repeat(1967)}}`,
    ]) assert.throws(() => read(bad), code("bad-client-data"), bad.slice(0, 80));
  });

  test("WebCrypto signatures round-trip through DER, low-s normalization and the config decoder", async () => {
    const { wallet, phone, birth } = survivors();
    const draft = replaceDraft(birth);
    const signer = draft.signers[1];
    const challenge = glaux.hexToBytes(signer.digest);
    const { response } = await mockPasskeys([phone]).get({ publicKey: { challenge } });
    const { authenticatorData, clientDataJSON } = response;
    const message = Buffer.concat([authenticatorData, createHash("sha256").update(clientDataJSON).digest()]);
    const privateKey = await webcrypto.subtle.importKey(
      "pkcs8", phone.privateKey.export({ format: "der", type: "pkcs8" }),
      { name: "ECDSA", namedCurve: "P-256" }, false, ["sign"],
    );
    // WebCrypto emits r || s. DER is the format returned by the browser's authenticator.
    const raw = Buffer.from(await webcrypto.subtle.sign({ name: "ECDSA", hash: "SHA-256" }, privateKey, message));
    const r = BigInt(glaux.bytesToHex(raw.subarray(0, 32)));
    const originalS = BigInt(glaux.bytesToHex(raw.subarray(32)));
    const lowS = originalS <= P256_ORDER / 2n ? originalS : P256_ORDER - originalS;
    const first = glaux.parseEthSignatureToCompact(signatureHex(wallet.sign(draft.signers[0].digest))).compact;
    const proof = glaux.parseEthSignatureToCompact(signatureHex(walletKey("next").sign(draft.signers[2].digest))).compact;
    for (const s of [lowS, P256_ORDER - lowS]) {
      const signature = Buffer.from(derSignature(r, s), "hex");
      assert.deepEqual(glaux.parseDerEcdsaSignature(signature), { r, s });
      assert.equal(glaux.normalizeP256LowS(s), lowS);
      assert.ok(lowS <= P256_ORDER / 2n);
      const credentials = { get: async () => ({ response: { ...response, signature } }) };
      const packed = await glaux.signWithPasskey({
        context: SECURE, credentials, crypto: webcrypto, publicKey: phone.key, digest: signer.digest,
      });
      const fields = glaux.bytesToHex(clientDataJSON.subarray(81, -1));
      const prefix = glaux.concatHex("0x25", glaux.bytesToHex(authenticatorData), glaux.uintHex(glaux.hexLength(fields), 2), fields, word(r));
      assert.equal(packed, glaux.concatHex(prefix, word(lowS)));
      assert.ok(await glaux.verifyCompactSignature(signer, packed, webcrypto));
      const block = glaux.encodeUpdateBlock({ ...draft, signatures: [first, glaux.concatHex(prefix, word(s))], proof });
      const decoded = glaux.decodeAccountCalldata(glaux.concatHex(SELECTORS["glaux.config"], block));
      assert.equal(decoded.path, "glaux.config");
      assert.equal(decoded.blocks[0].op, glaux.OP.REPLACE);
      assert.ok(JSON.parse(decoded.blocks[0].signedIdentity).includes(glaux.concatHex(first, packed)));
    }
  });

  test("browser assertions require secure context, UP and UV, exact client data and the right key", async () => {
    const key = passkey();
    const sign = (credentials, options = {}) => glaux.signWithPasskey({
      context: { ...SECURE, navigator: { credentials } }, crypto: webcrypto, publicKey: key.key, digest, ...options,
    });
    const credentials = mockPasskeys([key]);
    await assert.rejects(sign(credentials, { context: { ...SECURE, isSecureContext: false, navigator: { credentials } } }),
      code("insecure-context"));
    await assert.rejects(sign(credentials, { context: null, credentials }), code("insecure-context"));
    await assert.rejects(sign(undefined), code("no-webauthn"));
    assert.equal(credentials.requests.length, 0);
    const packed = await sign(credentials, { credentialId: key.id, rpId: "localhost" });
    assert.ok(await glaux.verifyCompactSignature({ kind: 2, key: key.key, digest }, packed, webcrypto));
    assert.deepEqual(credentials.requests[0], {
      challenge: glaux.hexToBytes(digest), userVerification: "required",
      allowCredentials: [{ type: "public-key", id: glaux.hexToBytes(key.id) }], rpId: "localhost",
    });
    for (const flags of [0x00, 0x01, 0x04]) {
      await assert.rejects(sign(mockPasskeys([key], { flags })), code("bad-signature"), String(flags));
    }
    for (const length of [36, 256]) {
      await assert.rejects(sign(mockPasskeys([key], { length })), code("bad-signature"), String(length));
    }
    for (const clientData of [
      (json, challenge) => json.replace(challenge, "A".repeat(43)),
      (_json, challenge) => `{"challenge":"${challenge}","type":"webauthn.get","origin":"https://localhost"}`,
      (_json, challenge) => `{"type":"webauthn.get","challenge":"${challenge}","origin":"${"é".repeat(980)}"}`,
    ]) await assert.rejects(sign(mockPasskeys([key], { clientData })), code("bad-client-data"));
    await assert.rejects(sign(credentials, { publicKey: passkey().key }), code("wrong-signer"));
    await assert.rejects(sign(credentials, { publicKey: "0x" + "01".repeat(64) }), code("bad-key"));
  });

  test("reserved challenges and invalid P-256 coordinates fail before prompting", async () => {
    const key = passkey();
    const credentials = mockPasskeys([key]);
    const sign = (options) => glaux.signWithPasskey({
      context: SECURE, credentials, crypto: webcrypto, publicKey: key.key, digest, ...options,
    });
    for (const digest of [ZERO32, word(P256_ORDER)]) await assert.rejects(sign({ digest }), code("bad-signature"));
    for (const publicKey of [
      glaux.concatHex(ZERO32, ZERO32),
      glaux.concatHex(word(P256_FIELD), word(1)),
      glaux.concatHex(word(1), word(P256_FIELD)),
    ]) await assert.rejects(sign({ publicKey }), code("bad-key"));
    assert.equal(credentials.requests.length, 0);
  });

  test("reserved message hashes are rejected before ECDSA verification", async () => {
    const { pre } = vectors[0];
    const { authenticatorData, clientDataFields, word0: r, word1: s } = pre.sig;
    for (const m of [ZERO32, word(P256_ORDER)]) {
      const messageLength = glaux.hexLength(authenticatorData) + 32;
      let verifications = 0;
      const crypto = { subtle: {
        importKey: (...args) => webcrypto.subtle.importKey(...args),
        digest: async (name, bytes) =>
          bytes.length === messageLength ? glaux.hexToBytes(m) : webcrypto.subtle.digest(name, bytes),
        verify: async () => { verifications++; return true; },
      } };
      const signature = { kind: 2, authenticatorData, clientDataFields, r, s };
      assert.equal(await glaux.verifyWebAuthnP256(pre.key, pre.digest, signature, crypto), false);
      assert.equal(verifications, 0);
    }
  });
});

describe("two-survivor signing", () => {
  const environment = (wallet, phone, more = {}) => ({
    context: SECURE,
    provider: mockWallet([wallet, walletKey("next")]),
    credentials: mockPasskeys([phone]),
    crypto: webcrypto,
    storage: memoryStorage(),
    ...more,
  });

  test("a REPLACE and then a spend go straight into the planner", async () => {
    const { wallet, phone, birth } = survivors();
    const fresh = passkey();
    const env = environment(wallet, phone, { credentials: mockPasskeys([phone, fresh]) });
    const draft = replaceDraft(birth, { newKind: "2", newKey: fresh.key });
    const { block, calldata } = await glaux.signDraft(draft, { ...env, credentialIds: [undefined, phone.id, fresh.id] });
    assert.equal(calldata, SELECTORS["glaux.config"] + block.slice(2));
    const decoded = glaux.decodeBlock(block);
    assert.equal(decoded.before, glaux.decodeBirth(birth).commitment);
    assert.deepEqual([decoded.op, decoded.index, decoded.after.slotHashes[0]], [1, 0, glaux.slotHash(2, fresh.key)]);
    assert.equal(glaux.decodeAccountCalldata(calldata).path, "glaux.config");
    // A REPLACE names no chain, so the wallet is not asked for one.
    assert.deepEqual(env.provider.requests.map(({ method }) => method), ["eth_requestAccounts", "eth_signTypedData_v4"]);
    const [signer, json] = signRequests(env.provider)[0].params;
    assert.equal(signer, glaux.checksumAddress(wallet.address));
    assert.deepEqual(Object.keys(JSON.parse(json).domain), ["name", "version", "verifyingContract"]);

    const data = glaux.appendBlock(birth, block);
    const calls = [{ to: "0x" + "22".repeat(20), value: "1000000000000000000", minCallGas: 50000, data: "0x" }];
    const next = spendDraft(data, { voters: ["0", "1"], calls: JSON.stringify(calls), now: 1_800_000_000 });
    const signed = await glaux.signDraft(next, { ...env, credentialIds: [fresh.id] });
    assert.equal(glaux.decodeAccountCalldata(signed.calldata).path, "glaux.spend");
    const spend = glaux.parseSpend(signed.calldata);
    assert.equal(spend.calls[0].value, 10n ** 18n);
    const { steps } = glaux.planTransactions(glaux.parsePackage(data), freshTarget(), { spend });
    assert.equal(steps.length, 1);
    const inner = glaux.decodeEntryCalldata(steps[0].data).accountCalldata;
    assert.equal(glaux.decodeAccountCalldata(inner).path, "glaux.updateAndSpend");
  });

  test("a new wallet key proves itself with GlauxConfig", async () => {
    const { wallet, phone, birth } = survivors();
    const env = environment(wallet, phone);
    const newKey = glaux.checksumAddress(walletKey("next").address);
    const { block } = await glaux.signDraft(replaceDraft(birth, { newKey }), env);
    assert.equal(glaux.decodeBlock(block).newKey.key, walletKey("next").address);
    assert.deepEqual(
      signRequests(env.provider).map(({ params }) => JSON.parse(params[1]).primaryType),
      ["GlauxConfigVote", "GlauxConfig"],
    );
  });

  test("the journal allows the same content again and nothing else at that place", async () => {
    const { wallet, phone, birth } = survivors();
    const env = environment(wallet, phone);
    const asked = () => [signRequests(env.provider).length, env.credentials.requests.length];
    for (const draft of [spendDraft(birth), spendDraft(birth), replaceDraft(birth), replaceDraft(birth)]) {
      await glaux.signDraft(draft, env);
    }
    const before = asked();
    for (const draft of [spendDraft(birth, { validUntil: "2000000001" }), replaceDraft(birth, { newSalt: word(2) })]) {
      await assert.rejects(glaux.signDraft(draft, env), code("journal-conflict"));
    }
    assert.deepEqual(asked(), before);
    // Another nonce and another chain are other places.
    await glaux.signDraft(spendDraft(birth, { nonce: "1", validUntil: "2000000001" }), env);
    const base = { ...env, provider: mockWallet([wallet], { chainId: 84532 }) };
    await glaux.signDraft(spendDraft(birth, { chainId: 84532, validUntil: "2000000001" }), base);
  });

  test("concurrent drafts for one nonce reserve under one lock before either signing prompt", async () => {
    const { wallet, phone, birth } = survivors();
    const locks = memoryLocks();
    const context = { ...SECURE, navigator: { locks } };
    const store = memoryStorage();
    const storage = {
      getItem(name) {
        assert.ok(locks.held.has(name), "the journal read must be under the slot lock");
        return store.getItem(name);
      },
      setItem(name, value) {
        assert.ok(locks.held.has(name), "the journal write must be under the slot lock");
        store.setItem(name, value);
      },
    };
    const attempts = ["2000000000", "2000000001"].map((validUntil) => {
      const draft = spendDraft(birth, { validUntil });
      const env = environment(wallet, phone, { context, storage });
      const provider = env.provider;
      env.provider = {
        request(request) {
          if (request.method === "eth_signTypedData_v4") {
            const [entry] = store.items.values();
            assert.equal(JSON.parse(entry).digest, draft.journal.entry.digest);
          }
          return provider.request(request);
        },
      };
      return { result: glaux.signDraft(draft, env), provider, credentials: env.credentials };
    });
    const results = await Promise.allSettled(attempts.map(({ result }) => result));
    const loserIndex = results.findIndex(({ status }) => status === "rejected");
    assert.ok(loserIndex >= 0);
    const loser = results[loserIndex];
    code("journal-conflict")(loser.reason);
    assert.equal(results[1 - loserIndex].status, "fulfilled", results[1 - loserIndex].reason);
    assert.equal(store.items.size, 1);
    const other = attempts[loserIndex];
    assert.deepEqual([signRequests(other.provider).length, other.credentials.requests.length], [0, 0]);
  });

  test("a spend that expires during wallet pre-flight leaves the journal free", async (t) => {
    const { wallet, phone, birth } = survivors();
    const draft = spendDraft(birth);
    let time = draft.validUntil;
    t.mock.method(Date, "now", () => time * 1000);
    const env = environment(wallet, phone);
    const provider = env.provider;
    env.provider = {
      async request(request) {
        if (request.method === "eth_requestAccounts") time += 1;
        return provider.request(request);
      },
    };
    await assert.rejects(glaux.signDraft(draft, env), code("expired"));
    assert.equal(env.storage.items.size, 0);
    assert.deepEqual([signRequests(provider).length, env.credentials.requests.length], [0, 0]);
  });

  test("a changed input stops signing while the wallet chain check is pending", async () => {
    const { wallet, phone, birth } = survivors();
    const controller = new AbortController();
    const env = environment(wallet, phone, { signal: controller.signal });
    const provider = env.provider;
    let chainChecks = 0;
    env.provider = {
      async request(request) {
        if (request.method === "eth_chainId" && ++chainChecks === 2) controller.abort();
        return provider.request(request);
      },
    };
    await assert.rejects(glaux.signDraft(spendDraft(birth), env), code("aborted"));
    assert.deepEqual([signRequests(provider).length, env.credentials.requests.length], [0, 0]);
  });

  test("nothing is signed without a journal, a secure context or the right chain", async () => {
    const { wallet, phone, birth } = survivors();
    const refused = async (more, expected) => {
      const env = environment(wallet, phone, more);
      await assert.rejects(glaux.signDraft(spendDraft(birth), env), code(expected));
      assert.deepEqual([signRequests(env.provider).length, env.credentials.requests.length], [0, 0], expected);
      return env;
    };
    await refused({ storage: undefined }, "no-journal");
    await refused({ context: { ...SECURE, navigator: {} } }, "no-journal");
    const full = { getItem: () => null, setItem: () => { throw new Error("quota"); } };
    await refused({ storage: full }, "no-journal");
    const elsewhere = await refused({ provider: mockWallet([wallet], { chainId: 1 }) }, "chain-mismatch");
    assert.equal(elsewhere.storage.items.size, 0);
    for (const context of [
      undefined,
      { isSecureContext: true, location: { protocol: "file:" } },
      { isSecureContext: false, location: { protocol: "http:" } },
    ]) await refused({ context }, "insecure-context");
  });

  test("drafts that must not be signed are refused", () => {
    const { wallet, birth } = survivors();
    for (const voters of [["2", "1"], ["1", "1"]]) assert.throws(() => spendDraft(birth, { voters }), code("bad-voters"));
    assert.throws(() => spendDraft(birth, { voters: ["0", "1"] }), code("unsupported-key"));
    assert.throws(() => spendDraft(birth, { validUntil: "0" }), code("out-of-range"));
    assert.throws(() => spendDraft(birth, { now: 2_000_000_001 }), code("expired"));
    assert.throws(() => spendDraft(birth, { expectedAccount: "0x" + "33".repeat(20) }), code("other-account"));
    assert.throws(() => replaceDraft(birth, { newKind: "3" }), code("unsupported-key"));
    assert.throws(() => replaceDraft(birth, { newKey: glaux.ZERO_ADDRESS }), code("bad-key"));
    assert.throws(() => replaceDraft(birth, { newKey: wallet.address }), code("bad-key"));
    assert.throws(() => glaux.draftSpend(glaux.parsePackage(birth), { voters: ["1", "2"] }), code("bad-number"));
    // NONCE_MAX (2^40 - 1) always reverts with Overflow() in GlauxState.bumpNonce; 2^40 - 2 is the max signable nonce.
    assert.throws(() => spendDraft(birth, { nonce: String(0xffffffffff) }), code("out-of-range"));
    assert.equal(spendDraft(birth, { nonce: String(0xfffffffffe) }).nonce, 0xfffffffffe);
    assert.equal(spendDraft(birth, { validUntil: String(0xffffffffff) }).validUntil, 0xffffffffff);
    assert.throws(() => spendDraft(birth, { validUntil: String(0x10000000000) }), code("out-of-range"));
    // Descriptor snapshots showing PQ mode, upgrade, or newer update nonces must stop classical signing.
    const baseSnapshot = {
      chain_id: 11155111, block_number: 1, block_hash: word(1), update_nonce: 0, pq_epoch: 0,
      commitment: glaux.decodeBirth(birth).commitment, pq_root: ZERO32, mode_pq: false,
    };
    const withSnapshot = (snapshot) => glaux.parsePackage(JSON.stringify({
      ...birthDescriptor,
      account: glaux.decodeBirth(birth).account,
      birth: { commitment: glaux.decodeBirth(birth).commitment, segment_bytes: birth, anchor: null },
      updates: [],
      snapshots: [snapshot],
    }));
    assert.throws(() => glaux.signingState(withSnapshot({ ...baseSnapshot, mode_pq: true })), code("wrong-state"));
    assert.throws(() => glaux.signingState(withSnapshot({
      ...baseSnapshot,
      upgrade: {
        epoch: 1, target: "0x" + "11".repeat(20), code_hash: word(2),
        scheme: glaux.ZERO_ADDRESS, scheme_epoch: 0, scheme_code_hash: ZERO32, publication_key: ZERO32,
      },
    })), code("wrong-state"));
    assert.throws(() => glaux.signingState(withSnapshot({ ...baseSnapshot, update_nonce: 1 })), code("history-behind"));
    assert.equal(glaux.signingState(withSnapshot(baseSnapshot)).updateNonce, 0);
    assert.throws(() => glaux.signingState(withSnapshot({ ...baseSnapshot, pq_epoch: 1, pq_root: word(1) })), code("state-mismatch"));
    assert.throws(() => glaux.signingState(withSnapshot({ ...baseSnapshot, commitment: word(2) })), code("state-mismatch"));
  });

  test("pre-flight refuses bad credential IDs, bad typed data, bad contexts and checksummed wallet signer works", async () => {
    const { wallet, phone, birth } = survivors();
    const env = environment(wallet, phone);
    // Malformed credential ID for signer 1 must fail before writing the journal or prompting signer 0.
    await assert.rejects(
      glaux.signDraft(spendDraft(birth), { ...env, credentialIds: [undefined, "not-hex"] }),
      code("not-hex"),
    );
    await assert.rejects(glaux.signDraft(spendDraft(birth), { ...env, credentialIds: null }), code("bad-encoding"));
    await assert.rejects(glaux.signDraft(spendDraft(birth), { ...env, credentialIds: [undefined, false] }), code("not-hex"));
    assert.equal(env.storage.items.size, 0);
    assert.equal(signRequests(env.provider).length, 0);

    // Checksummed signer works directly with signWithWalletKey; ZERO_ADDRESS and zero/K1_N digests are refused.
    const draft = spendDraft(birth);
    const voter = draft.signers[0];
    const compact = await glaux.signWithWalletKey({
      provider: mockWallet([wallet]), signer: glaux.checksumAddress(wallet.address),
      typedData: voter.typedData, digest: voter.digest,
    });
    assert.equal(glaux.hexLength(compact), 64);
    await assert.rejects(
      glaux.signWithWalletKey({
        provider: mockWallet([wallet]), signer: glaux.ZERO_ADDRESS, typedData: voter.typedData, digest: voter.digest,
      }),
      code("bad-key"),
    );
    assert.throws(() => glaux.ecrecover(ZERO32, 1n, 1n, 0), code("bad-signature"));
    assert.throws(() => glaux.ecrecover(word(K1_N), 1n, 1n, 0), code("bad-signature"));

    // Context allowlist allows https and loopback http only.
    glaux.requireSigningContext({ isSecureContext: true, location: { protocol: "http:", hostname: "localhost" } });
    glaux.requireSigningContext({ isSecureContext: true, location: { protocol: "http:", hostname: "127.0.0.1" } });
    glaux.requireSigningContext({ isSecureContext: true, location: { protocol: "http:", hostname: "[::1]" } });
    for (const bad of [
      { isSecureContext: true, location: { protocol: "http:", hostname: "example.com" } },
      { isSecureContext: true, location: { protocol: "about:", hostname: "" } },
      { isSecureContext: true, location: { protocol: "blob:", hostname: "localhost" } },
    ]) assert.throws(() => glaux.requireSigningContext(bad), code("insecure-context"));

    // Aborting during passkey get reports "aborted"; bad digest length fails before prompting.
    const controller = new AbortController();
    const abortingCreds = {
      get: async () => { controller.abort(); throw new DOMException("aborted", "AbortError"); },
    };
    await assert.rejects(
      glaux.signWithPasskey({
        context: SECURE, credentials: abortingCreds, crypto: webcrypto, publicKey: phone.key,
        digest: glaux.keccakText("x"), signal: controller.signal,
      }),
      code("aborted"),
    );
    let prompted = false;
    await assert.rejects(
      glaux.signWithPasskey({
        context: SECURE, credentials: { get: async () => { prompted = true; } },
        crypto: webcrypto, publicKey: phone.key, digest: "0x1234",
      }),
      code("bad-length"),
    );
    assert.equal(prompted, false);
    await assert.rejects(
      glaux.signWithPasskey({
        context: SECURE, credentials: { get: async () => { prompted = true; } }, crypto: webcrypto, publicKey: phone.key,
        digest: glaux.keccakText("x"), signal: controller.signal,
      }),
      code("aborted"),
    );
    assert.equal(prompted, false);

    // buildEip712TypedData and encodeCalls reject invalid/out-of-range inputs.
    const baseMsg = { updateNonce: 1, op: 1, index: 0, subject: word(1), newSalt: word(2) };
    assert.throws(() => glaux.buildEip712TypedData(ACCOUNT, { primaryType: "GlauxConfig", message: null }), code("bad-encoding"));
    assert.throws(() => glaux.buildEip712TypedData(ACCOUNT, { primaryType: "GlauxConfig", message: { ...baseMsg, updateNonce: "" } }), code("bad-number"));
    assert.throws(() => glaux.buildEip712TypedData(ACCOUNT, { primaryType: "GlauxConfig", message: { ...baseMsg, updateNonce: 65536 } }), code("out-of-range"));
    assert.throws(() => glaux.buildEip712TypedData(ACCOUNT, { primaryType: "GlauxConfig", message: { ...baseMsg, op: -1 } }), code("out-of-range"));
    assert.throws(() => glaux.buildEip712TypedData(ACCOUNT, { primaryType: "GlauxConfig", message: { ...baseMsg, op: "-1" } }), code("bad-number"));
    assert.throws(() => glaux.buildEip712TypedData(ACCOUNT, { primaryType: "GlauxConfig", message: { ...baseMsg, op: 3 } }), code("bad-encoding"));
    assert.throws(() => glaux.buildEip712TypedData(ACCOUNT, {
      primaryType: "GlauxConfigVote", message: { ...baseMsg, op: 4, voterIndex: 1, voterSlotHash: word(3) },
    }), code("bad-encoding"));
    assert.throws(() => glaux.encodeCalls([{ to: ACCOUNT, value: -1n, minCallGas: 1, data: "0x" }]), code("out-of-range"));
    assert.throws(() => glaux.encodeCalls([{ to: ACCOUNT, value: 1n << 256n, minCallGas: 1, data: "0x" }]), code("out-of-range"));
    assert.throws(() => glaux.encodeCalls([{ to: ACCOUNT, value: 0n, minCallGas: 0, data: "0x" }]), code("out-of-range"));
    assert.throws(() => glaux.encodeCalls([{ to: ACCOUNT, value: false, minCallGas: 1, data: "0x" }]), code("bad-number"));
    assert.throws(() => glaux.encodeCalls([{ to: ACCOUNT, value: Number.MAX_SAFE_INTEGER + 2, minCallGas: 1, data: "0x" }]), code("bad-number"));
    assert.throws(() => glaux.encodeCalls(Array(256)), code("too-long"));
  });

  test("signed updates are added to recovery data in its own form", () => {
    const descriptor = glaux.appendBlock(JSON.stringify(birthDescriptor), BLOCK_1);
    assert.equal(glaux.parsePackage(descriptor).headCommitment, origin.replace_a.after.commitment);
    const short = glaux.appendBlock(JSON.stringify({ birth: BIRTH, blocks: [BLOCK_1] }), BLOCK_2);
    const state = glaux.signingState(glaux.parsePackage(short));
    assert.equal(state.updateNonce, 2);
    assert.deepEqual(state.keys.map((item) => glaux.slotHash(item.kind, item.key)), state.slotHashes);
    assert.throws(() => glaux.appendBlock(BIRTH, BLOCK_2), code("broken-history"));
  });

  test("the page reviews, signs and hands the spend to panel 3", async () => {
    const { wallet, phone, birth } = survivors();
    const window = {
      ...SECURE, crypto: webcrypto, ethereum: mockWallet([wallet]), localStorage: memoryStorage(),
      navigator: { ...SECURE.navigator, credentials: mockPasskeys([phone]) },
    };
    const get = mockPage(window);
    get("chain").value = "arbitrum-sepolia";
    get("chain").dispatchEvent(new Event("change"));
    const fields = {
      account: "", "chain-id": "", "sign-data": birth, "sign-op": "spend", "sign-voter-a": "1", "sign-voter-b": "2",
      "sign-nonce": "0", "sign-valid-until": "4000000000", "sign-calls": "[]", "sign-rp-id": "",
      "sign-credential-a": "", "sign-credential-b": phone.id, "sign-credential-new": "",
    };
    for (const [id, value] of Object.entries(fields)) get(id).value = value;
    get("sign-op").dispatchEvent(new Event("change"));
    assert.deepEqual([get("sign-spend").hidden, get("sign-replace").hidden], [false, true]);

    get("sign-form").dispatchEvent(new Event("submit"));
    const review = await settled(get("sign-output"));
    assert.match(review, /Review before signing/);
    assert.match(review, /Arbitrum Sepolia \(421614\)/);
    assert.match(review, /passkey signs only for the domain/);
    assert.equal(signRequests(window.ethereum).length, 0);

    findText(get("sign-output"), "Sign with these two keys").click();
    const use = () => findText(get("sign-output"), "Use in panel 3");
    for (let i = 0; i < 1000 && !use(); i++) await new Promise((resolve) => setTimeout(resolve, 5));
    use().click();
    assert.equal(glaux.parseSpend(get("spend").value).validUntil, 4000000000);
    assert.equal(get("package").value, birth);

    get("sign-nonce").dispatchEvent(new Event("input"));
    assert.deepEqual(get("sign-output").children, []);

    // Changing any select via "change" also clears reviewed output, and empty hostname renders a readable note.
    for (const id of ["sign-voter-a", "sign-voter-b", "sign-seat", "sign-new-kind"]) {
      get("sign-form").dispatchEvent(new Event("submit"));
      assert.match(await settled(get("sign-output")), /Review before signing/);
      get(id).dispatchEvent(new Event("change"));
      assert.deepEqual(get("sign-output").children, [], id);
    }
    const fileWindow = { isSecureContext: true, location: { protocol: "file:", hostname: "" }, crypto: webcrypto };
    const getFile = mockPage(fileWindow);
    getFile("chain").value = "arbitrum-sepolia";
    getFile("chain").dispatchEvent(new Event("change"));
    for (const [id, value] of Object.entries(fields)) getFile(id).value = value;
    getFile("sign-op").dispatchEvent(new Event("change"));
    getFile("sign-form").dispatchEvent(new Event("submit"));
    assert.match(await settled(getFile("sign-output")), /runs on a local file/);

    const raw = get("spend").value;
    get("chain").value = "base-sepolia";
    get("chain").dispatchEvent(new Event("change"));
    get("package").value = JSON.stringify({ birth, account_calldata: raw });
    get("spend").value = "";
    get("target").value = "absent";
    get("plan-form").dispatchEvent(new Event("submit"));
    assert.match(await settled(get("plan-output")), /421614.*84532|84532.*421614/);
  });
});

describe("offline signing handoff", () => {
  const chainId = 421614;
  const calls = [{ to: ACCOUNT, value: "7", minCallGas: 50_000, data: "0x" + "ab".repeat(500) }];
  const spendOptions = { chainId, calls: JSON.stringify(calls), validUntil: "4000000000" };

  function devices(secondKind) {
    const first = passkey();
    const second = secondKind === 2 ? passkey() : walletKey("handoff second voter");
    const candidate = passkey();
    const secondKey = { kind: secondKind, key: second.key ?? second.address };
    const birth = birthOf([{ kind: 3, key: ACCOUNT }, { kind: 2, key: first.key }, secondKey]);
    const replace = replaceDraft(birth, { newKind: "2", newKey: candidate.key });
    const device = () => ({
      context: { ...SECURE, navigator: { locks: memoryLocks() } }, crypto: webcrypto, storage: memoryStorage(),
    });
    const a = {
      ...device(), credentials: mockPasskeys([first, candidate]), credentialIds: [first.id, undefined, candidate.id],
    };
    const b = {
      ...device(), conflicts: new Map(), expectedChainId: chainId,
      ...(secondKind === 2
        ? { credentials: mockPasskeys([second]), credentialIds: [undefined, second.id] }
        : { provider: mockWallet([second], { chainId }) }),
    };
    return { birth, first, second, secondKey, candidate, replace, a, b };
  }

  function fromQr(text) {
    const frames = glaux.handoffQrFrames(text);
    assert.ok(frames.length > 1);
    const id = /^GLXH1:([a-f0-9]{8}):/.exec(frames[0])[1];
    for (const [i, frame] of frames.entries()) {
      assert.equal(frame.split(":").slice(0, 3).join(":"), `GLXH1:${id}:${i + 1}/${frames.length}`);
      assert.ok(frame.length <= 905);
    }
    const reassembled = glaux.reassembleHandoffQr(frames.reverse().join("\n"));
    assert.equal(reassembled, text);
    return reassembled;
  }

  for (const secondKind of [2, 4]) {
    test(`two devices sign REPLACE and SPEND with voter kinds 2 and ${secondKind}`, async () => {
      const { birth, first, secondKey, candidate, replace, a, b } = devices(secondKind);
      const pack = glaux.parsePackage(birth);
      const json = await glaux.createSigningHandoff(replace, a);
      const { handoff, draft } = await glaux.reviewSigningHandoff(json, pack, b);
      assert.equal(handoff.schema, "glaux.signing-handoff.v1");
      assert.equal(handoff.role, "signer1-handoff");
      assert.equal(handoff.mode, "config");
      assert.equal(handoff.signer1.key, first.key);
      assert.equal(draft.signers[1].key, secondKey.key);
      assert.deepEqual(a.credentials.requests.map(({ challenge }) => glaux.bytesToHex(challenge)),
        [replace.signers[0].digest, replace.signers[2].digest]);
      assert.equal(b.storage.items.size, 0);

      const config = await glaux.completeSigningHandoff(fromQr(json), pack, b);
      const decoded = glaux.decodeAccountCalldata(config.calldata);
      assert.equal(decoded.path, "glaux.config");
      assert.equal(decoded.blocks[0].before, glaux.decodeBirth(birth).commitment);
      assert.equal(decoded.blocks[0].op, glaux.OP.REPLACE);
      assert.deepEqual(decoded.blocks[0].opening.keys.map(({ kind, key }) => ({ kind, key })),
        [{ kind: 2, key: first.key }, secondKey]);
      assert.equal(decoded.blocks[0].newKey.key, candidate.key);
      const next = glaux.appendBlock(birth, config.block);
      const updated = glaux.parsePackage(next);
      const spend = spendDraft(next, spendOptions);
      const spendJson = fromQr(await glaux.createSigningHandoff(spend, a));
      const reviewed = await glaux.reviewSigningHandoff(spendJson, updated, b);
      assert.equal(reviewed.handoff.mode, "spend");
      assert.equal(reviewed.handoff.chain_id, chainId);
      assert.equal(reviewed.handoff.update_nonce, 1);
      await assert.rejects(glaux.reviewSigningHandoff(spendJson, pack, b), code("state-mismatch"));

      const result = await glaux.completeSigningHandoff(spendJson, updated, b);
      const payment = glaux.decodeAccountCalldata(result.calldata);
      assert.equal(payment.path, "glaux.spend");
      assert.equal(payment.spend.validUntil, spend.validUntil);
      assert.deepEqual(payment.spend.calls, spend.calls);
      assert.deepEqual(payment.spend.opening.keys.map(({ kind, key }) => ({ kind, key })),
        [{ kind: 2, key: first.key }, secondKey]);
      assert.equal(a.credentials.requests.length, 3);
      if (secondKind === 2) {
        assert.deepEqual(b.credentials.requests.map(({ challenge }) => glaux.bytesToHex(challenge)),
          [replace.signers[1].digest, spend.signers[1].digest]);
      } else {
        assert.deepEqual(signRequests(b.provider).map(({ params }) => JSON.parse(params[1]).primaryType),
          ["GlauxConfigVote", "GlauxSpendVote"]);
        const combined = await glaux.completeSigningHandoff(spendJson, updated, { ...b, pendingUpdates: 1 });
        const decoded = glaux.decodeAccountCalldata(combined.calldata);
        assert.equal(decoded.path, "glaux.updateAndSpend");
        assert.equal(decoded.blocks[0].hex, config.block);
        assert.equal(decoded.spend.hex, result.calldata);
      }
    });
  }

  test("a wallet opens an ADD and a REMOVE handoff for a passkey voter", async () => {
    const { wallet, phone, birth } = survivors();
    const candidate = passkey();
    const a = {
      context: SECURE, crypto: webcrypto, storage: memoryStorage(), provider: mockWallet([wallet]),
      credentials: mockPasskeys([candidate]), credentialIds: [undefined, undefined, candidate.id],
    };
    const b = {
      context: SECURE, crypto: webcrypto, storage: memoryStorage(), credentials: mockPasskeys([phone]),
      credentialIds: [undefined, phone.id], conflicts: new Map(),
    };
    let data = birth;
    for (const [op, newKey, count] of [[glaux.OP.ADD, candidate.key, 4], [glaux.OP.REMOVE, undefined, 3]]) {
      const pack = glaux.parsePackage(data);
      const draft = glaux.draftConfig(pack, {
        op, voters: [1, 2], index: 3, newKind: 2, newKey, newSalt: word(count),
      });
      const text = await glaux.createSigningHandoff(draft, a);
      const { payload, signer1 } = JSON.parse(text);
      assert.equal(signer1.kind, 4);
      assert.equal(payload.new_key?.key, newKey);
      assert.equal(payload.new_key_sig === null, newKey === undefined);
      const result = await glaux.completeSigningHandoff(text, pack, b);
      const decoded = glaux.decodeAccountCalldata(result.calldata);
      assert.equal(decoded.path, "glaux.config");
      assert.equal(decoded.blocks[0].op, op);
      assert.equal(decoded.blocks[0].after.n, count);
      data = glaux.appendBlock(data, result.block);
    }
    assert.equal(a.credentials.requests.length, 1);
    assert.equal(b.credentials.requests.length, 2);
  });

  test("invalid envelopes and QR frames are refused before the second signer is asked", async () => {
    const { birth, replace, a, b } = devices(4);
    const pack = glaux.parsePackage(birth);
    const json = await glaux.createSigningHandoff(replace, a);
    const change = (mutate) => {
      const handoff = JSON.parse(json);
      mutate(handoff);
      return JSON.stringify(handoff);
    };
    const cases = [
      ["tampered digest", change((item) => { item.digest_check = ZERO32; }), "bad-handoff"],
      ["duplicate JSON key", json.replace('"mode":"config"', '"mode":"config","mode":"config"'), "bad-json"],
      ["unknown nested field", change((item) => { item.payload.extra = true; }), "unknown-field"],
      ["equal seats", change((item) => { item.opening.i1 = item.opening.i0; }), "out-of-range"],
      ["reversed seats", change((item) => { item.opening.i1 = 0; }), "out-of-range"],
      ["duplicate voter", change((item) => { item.opening.slot_hashes[2] = item.signer1.slot_hash; }), "bad-handoff"],
      ["same key in another kind", change((item) => { item.opening.slot_hashes[2] = glaux.slotHash(1, item.signer1.key); }), "bad-handoff"],
      ["bad first signature", change((item) => { item.signer1.sig = "0x"; }), "bad-signature"],
      ["bad candidate proof", change((item) => { item.payload.new_key_sig = "0x"; }), "bad-signature"],
    ];
    for (const [label, invalid, expected] of cases) {
      await assert.rejects(glaux.completeSigningHandoff(invalid, pack, b), code(expected), label);
    }

    const spend = await glaux.createSigningHandoff(spendDraft(birth, spendOptions), a);
    await assert.rejects(glaux.completeSigningHandoff(spend, pack, { ...b, expectedChainId: 84532 }), code("chain-mismatch"));
    assert.deepEqual(b.provider.requests, []);
    assert.equal(b.conflicts.size, 0);

    const [first, ...rest] = glaux.handoffQrFrames(json);
    const wrongId = (frame) => frame.replace(/^(GLXH1:)[a-f0-9]/, (_, prefix) => prefix + (frame[6] === "0" ? "1" : "0"));
    assert.throws(() => glaux.reassembleHandoffQr([wrongId(first), ...rest].join("\n")), /different handoffs/);
    assert.throws(() => glaux.reassembleHandoffQr(rest.join("\n")), /incomplete/);
    assert.throws(() => glaux.reassembleHandoffQr([first, first, ...rest].join("\n")), /duplicate QR frame/);
    assert.throws(() => glaux.reassembleHandoffQr([first, ...rest].map(wrongId).join("\n")), /checksum failed/);
  });

  test("conflicting config and spend handoffs at the same nonce are refused in memory", async () => {
    const { birth, candidate, replace, a, b } = devices(4);
    const pack = glaux.parsePackage(birth);
    const otherReplace = replaceDraft(birth, { newKind: "2", newKey: candidate.key, newSalt: word(2) });
    for (const [original, alternate] of [
      [replace, otherReplace],
      [spendDraft(birth, spendOptions), spendDraft(birth, { ...spendOptions, validUntil: "4000000001" })],
    ]) {
      const first = await glaux.createSigningHandoff(original, a);
      const other = await glaux.createSigningHandoff(alternate, { ...a, storage: memoryStorage() });
      await glaux.reviewSigningHandoff(first, pack, b);
      await glaux.reviewSigningHandoff(first, pack, b);
      await assert.rejects(glaux.completeSigningHandoff(other, pack, b), (error) => {
        code("handoff-conflict")(error);
        assert.ok(error.message.includes(JSON.parse(first).digest_check));
        assert.ok(error.message.includes(JSON.parse(other).digest_check));
        return true;
      });
    }
    assert.equal(b.conflicts.size, 2);
    assert.equal(b.storage.items.size, 0);
    assert.deepEqual(b.provider.requests, []);
  });

  test("panel 6 warns on an RP hash mismatch and renders paged QR frames as SVG", async () => {
    const { birth, first, a, b } = devices(4);
    const open = (env, fields) => {
      const get = mockPage({
        ...env.context, crypto: env.crypto, ethereum: env.provider, localStorage: env.storage,
        navigator: { ...env.context.navigator, credentials: env.credentials },
      });
      get("chain").value = "arbitrum-sepolia";
      get("chain").dispatchEvent(new Event("change"));
      for (const [id, value] of Object.entries({
        account: "", "chain-id": "", "sign-data": birth, "sign-op": "spend",
        "sign-credential-a": "", "sign-credential-b": "", "sign-credential-new": "", "sign-rp-id": "", ...fields,
      })) get(id).value = value;
      return get;
    };
    const credentials = mockPasskeys([first], { rpId: "enrollment.example" });
    const send = open({ ...a, credentials }, {
      "sign-voter-a": "1", "sign-voter-b": "2", "sign-credential-a": first.id, "sign-rp-id": "localhost",
      "sign-nonce": "0", "sign-valid-until": spendOptions.validUntil, "sign-calls": spendOptions.calls,
    });
    send("sign-form").dispatchEvent(new Event("submit"));
    const output = send("sign-output");
    assert.match(await settled(output), /Review before signing/);
    assert.doesNotMatch(textOf(output), /RP domain mismatch/);
    findText(output, "Sign first vote and export handoff").click();
    assert.match(await settled(output.children.at(-1)), /RP domain mismatch: the authenticator's RP ID hash differs from localhost/);
    const textarea = (node, label) => findElement(node, ({ attributes }) => attributes.get("aria-label") === label);
    const json = textarea(output, "Signing handoff JSON").value;
    const next = findText(output, "Next frame");
    const previous = findText(output, "Previous frame");
    assert.ok(previous.disabled);
    const frames = [];
    do {
      if (frames.length) next.click();
      const frame = textarea(output, "Current QR frame text").value;
      frames.push(frame);
      const svg = findElement(output, ({ tagName }) => tagName === "svg");
      assert.equal(svg.namespaceURI, "http://www.w3.org/2000/svg");
      const [background, foreground] = svg.children;
      assert.deepEqual([background.tagName, foreground.tagName], ["rect", "path"]);
      assert.equal(foreground.namespaceURI, svg.namespaceURI);
      const { version, modules, viewSize, path } = glaux.encodeQr(frame);
      assert.equal(svg.attributes.get("viewBox"), `0 0 ${viewSize} ${viewSize}`);
      assert.equal(foreground.attributes.get("d"), path);
      assert.ok(version >= 1 && version <= 25);
      assert.equal(modules.length, 17 + 4 * version);
      assert.equal(viewSize, modules.length + 8);
      const raster = modules.map(() => new Uint8Array(modules.length));
      const runs = [...path.matchAll(/M(\d+) (\d+)h(\d+)v1H\1z/g)];
      assert.equal(runs.map(([command]) => command).join(""), path);
      for (const [, left, top, length] of runs) {
        const x = Number(left) - 4, y = Number(top) - 4, width = Number(length);
        assert.ok(x >= 0 && y >= 0 && y < modules.length && width > 0 && x + width <= modules.length);
        raster[y].fill(1, x, x + width);
      }
      assert.deepEqual(raster, modules);
      assert.deepEqual([...modules[3].slice(0, 7)], [1, 0, 1, 1, 1, 0, 1]);
    } while (!next.disabled);
    assert.ok(frames.length > 1);
    assert.ok(findText(output, `${frames.length}/${frames.length}`));
    previous.click();
    assert.equal(textarea(output, "Current QR frame text").value, frames.at(-2));
    const pasted = frames.reverse().join("\n");
    assert.equal(glaux.reassembleHandoffQr(pasted), json);

    const receive = open(b, { "handoff-input": pasted, "handoff-updates": "" });
    receive("handoff-form").dispatchEvent(new Event("submit"));
    const imported = receive("handoff-output");
    assert.match(await settled(imported), /The first signature and opening were verified locally/);
    findText(imported, "Sign as the second voter").click();
    await settled(imported.children.at(-1));
    const result = textarea(imported, "glaux.spend calldata");
    assert.ok(result, textOf(imported));
    const calldata = result.value;
    assert.equal(glaux.decodeAccountCalldata(calldata).path, "glaux.spend");
  });
});

describe("offline bundle", () => {
  test("package_recovery_web.py builds and verifies the app with the signing files", (t) => {
    const root = fileURLToPath(new URL("../../../", import.meta.url));
    const scratch = mkdtempSync(fileURLToPath(new URL("./.glaux-bundle-", import.meta.url)));
    t.after(() => rmSync(scratch, { recursive: true, force: true }));
    const source = joinPath(root, "apps/recovery-web");
    const isolatedRoot = joinPath(scratch, "source");
    const isolatedApp = joinPath(isolatedRoot, "apps/recovery-web");
    mkdirSync(isolatedApp, { recursive: true });
    cpSync(joinPath(root, "LICENSE"), joinPath(isolatedRoot, "LICENSE"));
    for (const name of readdirSync(source).filter((name) => name !== "test" && !name.startsWith("."))) {
      cpSync(joinPath(source, name), joinPath(isolatedApp, name), { recursive: true });
    }
    const script = joinPath(root, "scripts/tools/package_recovery_web.py");
    const tool = (...args) => JSON.parse(execFileSync("python3", ["-I", script, ...args, "--json"], { encoding: "utf8" }));
    const built = tool("build", "--root", isolatedRoot, "--out-dir", joinPath(scratch, "bundle"));
    assert.equal(built.status, "BUILT");
    assert.equal(tool("verify", "--archive", built.archive, "--manifest", built.manifest).status, "VERIFIED");
    const { files } = JSON.parse(readFileSync(built.manifest, "utf8"));
    for (const name of ["digest", "signing", "handoff", "qr", "sha256", "capsule"]) {
      const path = `lib/${name}.js`;
      assert.ok(files.some((file) => file.path === path), path);
    }
  });
});

// ------------------------------------------------------------------ SHA-256, capsules and anchors

describe("SHA-256 and storage slots", () => {
  const hex = (text) => glaux.sha256Hex(new TextEncoder().encode(text));

  test("FIPS 180-4 known answers", () => {
    assert.equal(hex(""), "0xe3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");
    assert.equal(hex("abc"), "0xba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
    assert.equal(
      hex("abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"),
      "0x248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1",
    );
  });

  test("agrees with Node at every padding boundary", () => {
    for (let length = 0; length <= 200; length++) {
      const bytes = new Uint8Array(randomBytes(length));
      assert.equal(glaux.sha256Hex(bytes), "0x" + createHash("sha256").update(bytes).digest("hex"), String(length));
    }
    assert.equal(glaux.sha256(new Uint8Array(0)).length, 32);
    assert.throws(() => glaux.sha256("abc"), code("bad-encoding"));
  });

  test("SHA-256 handles nonzero offsets and large messages", () => {
    const backing = randomBytes(2 * 1024 * 1024 + 128);
    for (const length of [55, 56, 63, 64, 65, 1024 * 1024, 2 * 1024 * 1024 + 56]) {
      const bytes = backing.subarray(9, 9 + length);
      assert.equal(glaux.sha256Hex(bytes), "0x" + createHash("sha256").update(bytes).digest("hex"), String(length));
    }
    const millionAs = new Uint8Array(1000000).fill(0x61);
    assert.equal(glaux.sha256Hex(millionAs), "0xcdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0");
  });

  test("the five storage slots are the ones of the SDK and contracts", () => {
    const slot = (name) => word(BigInt(glaux.keccakText(name)) - 1n);
    assert.equal(glaux.STATE_SLOT, slot("glaux.account.state"));
    assert.equal(glaux.PQ_ROOT_SLOT, slot("glaux.account.pqRoot"));
    assert.equal(glaux.MODULE_SLOT, slot("glaux.account.module"));
    assert.equal(glaux.MODULE_HASH_SLOT, slot("glaux.account.moduleHash"));
    assert.equal(glaux.INIT_POLICY_SLOT, slot("glaux.account.initPolicy"));
  });
});

const hexOf = (value, bytes) => glaux.uintHex(value, bytes).slice(2);
const joinHex = (...words) => words.map((value) => value.slice(2)).join("");
const PQ_LEG = (index, byte) => hexOf(index, 1) + byte.repeat(32) + "00".repeat(7856);
const PQ_IDS = [...["11", "22"].map((byte) => glaux.keyId("0x" + byte.repeat(32))), ZERO32, ZERO32];
const TEST_MODULE = { module: "0x" + "ab".repeat(20), codeHash: "0x" + "cd".repeat(32), initPolicyHash: "0x" + "ef".repeat(32) };

const descriptorFor = ({ account, commitment, segment, updates = [], pqChanges }) => ({
  schema: glaux.DESCRIPTOR_SCHEMA,
  protocol_version: glaux.PROTOCOL_VERSION,
  account,
  deployment: { ...glaux.DEPLOYMENT },
  birth: { commitment, segment_bytes: segment, anchor: null },
  updates: updates.map((block, i) => ({
    update_nonce: i + 1, op: glaux.decodeBlock(block).opName, block_bytes: block, published_on: [],
  })),
  ...(pqChanges ? { pq_changes: pqChanges } : {}),
  snapshots: [],
});

/** The recorded account: its birth and two REPLACE updates. */
const recorded = (edit) => {
  const value = descriptorFor({ account: ACCOUNT, commitment: BIRTH_C, segment: BIRTH, updates: [BLOCK_1, BLOCK_2] });
  edit?.(value);
  return value;
};

/** A post-quantum birth with a module. Its proofs are filler. */
const nativeFixture = () => {
  const pqRoot = glaux.pqRoot(1, PQ_IDS);
  const segment = "0x00" + hexOf(1, 4) + joinHex(...PQ_IDS, ZERO32) +
    joinHex(TEST_MODULE.module, TEST_MODULE.codeHash, TEST_MODULE.initPolicyHash) + PQ_LEG(0, "11") + PQ_LEG(1, "22");
  const commitment = glaux.commitPqBirth(glaux.commitX(pqRoot, ZERO32), TEST_MODULE);
  const account = glaux.create2Address(commitment);
  return { pqRoot, commitment, account, descriptor: descriptorFor({ account, commitment, segment }) };
};

// An independent writer for the capsule frame and its digests. Every string in these fixtures is ASCII.
const canon = (value) => {
  if (Array.isArray(value)) return `[${value.map(canon)}]`;
  if (typeof value === "bigint") return value.toString(10);
  if (typeof value === "string") {
    return JSON.stringify(value).replace(/[\u007f-\uffff]/g, (char) => `\\u${char.charCodeAt(0).toString(16).padStart(4, "0")}`);
  }
  if (value === null || typeof value !== "object") return JSON.stringify(value);
  return `{${Object.keys(value).sort().map((key) => `${JSON.stringify(key)}:${canon(value[key])}`)}}`;
};
const capsuleHash = (domain, value) =>
  "0x" + createHash("sha256").update(`glaux.recovery-capsule.v1/${domain}\0${canon(value)}`).digest("hex");
const frameOf = (text, magic = "GLXC") => {
  const body = Buffer.from(text, "latin1");
  const header = Buffer.alloc(8);
  header.write(magic);
  header.writeUInt32BE(body.length, 4);
  return new Uint8Array(Buffer.concat([header, body]));
};

function moduleCertificateFixture() {
  const keys = ["a1", "a2", "a3"];
  const slots = keys.map((byte) => glaux.slotHash(3, "0x" + byte.repeat(20)));
  const curve = (byte) => "03" + byte.repeat(20);
  const filler = "00".repeat(64);
  const next = [PQ_IDS[0], glaux.keyId("0x" + "33".repeat(32)), ZERO32, ZERO32];
  const firstRoot = glaux.pqRoot(1, PQ_IDS);
  const secondRoot = glaux.pqRoot(2, next);
  const commitmentAt = (root, salt = ZERO32) => glaux.commitC(3, slots, glaux.commitX(root, salt));
  const commitment = commitmentAt(firstRoot);
  const segment = "0x03" + joinHex(...slots) + hexOf(1, 4) + joinHex(...PQ_IDS, ZERO32) +
    keys.map((key) => curve(key) + filler).join("") + PQ_LEG(0, "11") + PQ_LEG(1, "22");
  const update = "0x04" + curve("a1") + curve("a2") + joinHex(slots[2], glaux.commitX(firstRoot, ZERO32)) + filler + filler +
    "0500" + joinHex(firstRoot, ZERO32, word(1), TEST_MODULE.module, TEST_MODULE.codeHash, TEST_MODULE.initPolicyHash);
  const certificate = "0x" + hexOf(1, 4) + joinHex(...PQ_IDS, ...next) +
    PQ_LEG(0, "11") + PQ_LEG(1, "22") + PQ_LEG(1, "33");
  const pqChanges = [{ after_update_nonce: 1, pq_epoch: 2, key_ids: next, certificate }];
  const account = glaux.create2Address(commitment);
  return {
    descriptor: descriptorFor({ account, commitment, segment, updates: [update], pqChanges }),
    certificate, next, firstRoot, secondRoot, commitmentAt,
  };
}

// Generated by glaux#182's encodeRecoveryCapsule, with the signed builder for the recorded history and the
// structural replay for fixtures with placeholder proofs. Both decoders checked the exact same frame bytes.
function checkSdkVector(descriptor, header, checkpoints, digest, frameHash) {
  const capsule = glaux.buildCapsule(descriptor);
  const bytes = glaux.encodeCapsule(capsule);
  assert.equal(Buffer.from(bytes.subarray(0, 8)).toString("hex"), header);
  assert.deepEqual(capsule.lineage.map((step) => step.checkpoint_digest), checkpoints);
  assert.equal(capsule.capsule_digest, digest);
  assert.equal(createHash("sha256").update(bytes).digest("hex"), frameHash);
  const sdkFrame = frameOf(canon({ ...capsule, capsule_digest: digest, head_digest: checkpoints.at(-1),
    lineage: capsule.lineage.map((entry, i) => ({ ...entry, checkpoint_digest: checkpoints[i] })) }));
  assert.deepEqual(bytes, sdkFrame);
  const wrapped = new Uint8Array(sdkFrame.length + 7);
  wrapped.set(sdkFrame, 7);
  assert.equal(glaux.verifyCapsuleOffline(wrapped.subarray(7), {
    expectedGenesisCommitment: descriptor.birth.commitment,
  }).capsule_digest, digest);
}

describe("SDK capsule golden vectors", () => {
  test("SDK golden recorded descriptor normalizes missing pq_changes", () => {
    checkSdkVector(recorded(), "474c584300001799", [
      "0x274009bf8aed19d3d3005cd068590fee8e4c28c409226255a017422141e93bc1",
      "0xb92db2dd20e889de3ca8159868aa83373db8fa8ee2baef1e9cca26afbc5ffd04",
      "0x665f339106d6ccfda795df1ad02d1afb3b355ba8ad038cef1b8f2abc4c43ac31",
    ], "0xe2ac5738830e60cfea3703265b34228890e69f1b41071ce936faeb83b54fe920",
    "28111267fb071b2237208f2433614692fe67fa53704e8d8f04c5966ef2c323b1");
  });

  test("SDK golden signed module settings and PQ certificate checkpoints", () => {
    checkSdkVector(moduleCertificateFixture().descriptor, "474c58430001487a", [
      "0xab64c833f038ec36a42934ac9937e51d91d17d6521dfde028747e6721fadbb66",
      "0x496d2a94fd887be38975b06d08332a6007fd459f96ec045d7287cf688bd4485b",
      "0x9c87673119695ab326c39ec8933718b5cbfde41254e244cbfddf4b070adab12b",
    ], "0x5b0540b0c95ec8393321e89f15b9d6ffffa854202afef39f03785413d04ee221",
    "e481ce53fa0910082059f47cc21cfe751a7a36b48afd8405564c2440f36623a4");
  });

  test("SDK golden native PQ birth and module epoch", () => {
    checkSdkVector(nativeFixture().descriptor, "474c58430000835a", [
      "0x87cce9d1af4d8398cb24127ae4bd91428e85b9a7572b4d23e3b8bba5bcff84e7",
    ], "0x6946885f600be2323596c748cd49d033fa9e95539f9bb384724f7deb8ee0065b",
    "eb2c0d6d6e81c1790884094b1b15714d99a48c6abd3f42ecbc19b6bfa00171da");
  });

  test("SDK golden custom deployment and wide metadata", () => {
    const descriptor = recorded((d) => {
      d.deployment.implementation = "0x" + "91".repeat(20);
      d.deployment.init_hash = glaux.cloneInitHash(d.deployment.implementation);
      d.account = glaux.create2Address(d.birth.commitment, d.deployment.init_hash);
      d.protocol_version = "custom-é";
      d.birth.anchor = { chain_id: (1n << 255n) + 7n, block_number: (1n << 64n) - 1n, tx_hash: word(17) };
      d.snapshots = [{ chain_id: 1n << 200n, block_number: 1n << 63n, block_hash: word(18), update_nonce: 0,
        pq_epoch: 0, commitment: d.birth.commitment, pq_root: ZERO32, mode_pq: false }];
    });
    checkSdkVector(descriptor, "474c5843000019f8", [
      "0x5d3245db86c840f5d2d44ce10ad93bfd2bfedc5c70d9d2967c550ad637f54dff",
      "0xbd2020c0e821ea30d02ae3d3d397d3381e5bb00ed8f43c3b26dd9bae5a5e521c",
      "0x728868ed6a0d18d291739cc2ce0a24cb9610954c50c518b422d5bddcd718646a",
    ], "0x3ccb53bdf16e7e1d14be3a35a14fbc8f31d5a5240547f3fb8ebf2645c6d2206f",
    "400b7a18a590e8850828aced4ea904a0dce67028a6745abbdd0d2ff5e805a8cc");
  });
});

describe("recovery capsule", () => {
  const u = hexOf;
  const FILLER = "00".repeat(64);
  const curveKey = (byte) => "03" + byte.repeat(20);
  const slots = ["a1", "a2", "a3"].map((byte) => glaux.slotHash(3, "0x" + byte.repeat(20)));
  const opening = (root, salt) =>
    "0x04" + curveKey("a1") + curveKey("a2") + joinHex(slots[2], glaux.commitX(root, salt)) + FILLER + FILLER;

  test("round trips offline, with digests and field names of the v1 format", () => {
    const capsule = glaux.buildCapsule(recorded());
    const frame = glaux.encodeCapsule(capsule);
    assert.deepEqual(frame, frameOf(canon(capsule)));
    assert.deepEqual(glaux.decodeCapsule(frame), capsule);

    const { capsule_digest, ...body } = capsule;
    assert.equal(capsule_digest, capsuleHash("capsule", body));
    let previous = ZERO32;
    capsule.lineage.forEach((step, sequence) => {
      const { commitment, checkpoint_digest, ...rest } = step;
      assert.equal(step.sequence, sequence);
      assert.equal(step.prev_digest, previous);
      const preimage = { ...rest, account: ACCOUNT, init_hash: glaux.INIT_HASH, state_commitment: commitment };
      assert.equal(checkpoint_digest, capsuleHash("checkpoint", preimage));
      previous = checkpoint_digest;
    });
    assert.equal(capsule.head_digest, previous);
    assert.deepEqual(capsule.lineage.map((step) => step.kind), ["birth", "update", "update"]);
    assert.deepEqual([capsule.lineage[0].commitment, capsule.lineage[2].commitment], [BIRTH_C, FINAL_C]);
    assert.equal(capsule.genesis_commitment, BIRTH_C);

    const verified = glaux.verifyCapsuleOffline(frame);
    assert.equal(verified.status, "offline_unverified_freshness");
    assert.equal(verified.fresh, false);
    assert.equal(verified.reason, "no_live_state_read");
    assert.equal(verified.signatures_checked, false);
    assert.throws(() => glaux.verifyCapsuleOffline(frame, { expectedAccount: IMPLEMENTATION }), code("other-account"));
  });

  test("a post-quantum birth with a module starts at module epoch 1 and keeps the birth commitment", () => {
    const native = nativeFixture();
    const verified = glaux.verifyCapsuleOffline(glaux.encodeCapsule(glaux.buildCapsule(native.descriptor)));
    assert.equal(verified.native, true);
    assert.equal(verified.lineage.length, 1);
    const [birth] = verified.lineage;
    assert.deepEqual(
      [birth.module_epoch, birth.pq_epoch, birth.pq_root, birth.commitment],
      [1, 1, native.pqRoot, native.commitment],
    );
  });

  test("INIT_RESERVE moves the PQ epoch and SET_MODULE the module epoch", () => {
    const segment = "0x03" + joinHex(...slots) + u(0, 4) + joinHex(ZERO32, ZERO32, ZERO32, ZERO32, ZERO32) +
      ["a1", "a2", "a3"].map((byte) => curveKey(byte) + FILLER).join("");
    const commitment = glaux.commitC(3, slots, glaux.commitX(ZERO32, ZERO32));
    const root = glaux.pqRoot(1, PQ_IDS);
    const reserve = opening(ZERO32, ZERO32) + "0400" + joinHex(ZERO32, ZERO32, word(1)) + u(0, 4) +
      joinHex(ZERO32, ZERO32, ZERO32, ZERO32, ...PQ_IDS) + PQ_LEG(0, "11") + PQ_LEG(1, "22");
    const setModule = opening(root, word(1)) + "0500" + joinHex(root, word(1), word(2)) +
      joinHex(TEST_MODULE.module, TEST_MODULE.codeHash, TEST_MODULE.initPolicyHash);
    const account = glaux.create2Address(commitment);
    const { lineage } = glaux.buildCapsule(descriptorFor({ account, commitment, segment, updates: [reserve, setModule] }));
    assert.deepEqual(
      lineage.map((step) => [step.update_nonce, step.pq_epoch, step.pq_root, step.module_epoch]),
      [[0, 0, ZERO32, 0], [1, 1, root, 0], [2, 1, root, 1]],
    );
    assert.equal(lineage[2].commitment, glaux.commitC(3, slots, glaux.commitX(root, word(2))));
  });

  test("offline capsule verification pins the k2 deployment to protocol 0.15.0", async (t) => {
    const k2 = repoJson("deploy/glaux-k2-testnet-candidate.json");
    const { I, Entry, F, V, C, R } = k2.addresses;
    const descriptor = recorded((d) => {
      d.protocol_version = "0.15.0";
      d.deployment = {
        deployer: k2.deployer.toLowerCase(), implementation: I.toLowerCase(), entry: Entry.toLowerCase(),
        p256_soft: F.toLowerCase(), slh_verifier: V.toLowerCase(), checks: C.toLowerCase(), cold: R.toLowerCase(),
        init_hash: glaux.cloneInitHash(I),
      };
      d.account = glaux.create2Address(d.birth.commitment, d.deployment.init_hash);
    });
    const capsule = glaux.buildCapsule(descriptor);
    const verified = glaux.verifyCapsuleOffline(glaux.encodeCapsule(capsule));
    assert.equal(verified.descriptor.protocol_version, "0.15.0");
    assert.equal(verified.status, "offline_unverified_freshness");
    assert.equal(glaux.isPinnedDeployment(verified.descriptor.deployment), false);
    assert.throws(() => glaux.parsePackage(JSON.stringify(descriptor)), code("wrong-version"));

    const { capsule_digest: _digest, ...body } = capsule;
    for (const protocol_version of ["0.5.0", "0.6.0"]) {
      const content = { ...body, descriptor: { ...body.descriptor, protocol_version } };
      const frame = frameOf(canon({ ...content, capsule_digest: capsuleHash("capsule", content) }));
      assert.throws(() => glaux.verifyCapsuleOffline(frame), code("wrong-version"), protocol_version);
    }

    const first = anchorNode({ account: descriptor.account, runtime: glaux.cloneRuntime(I) });
    const get = livePage(t, { first, account: descriptor.account });
    await loadCapsule(get, descriptor);
    assert.deepEqual(badgeOf(await liveCheck(get)), ["badge warn", "live_unconfirmed"]);
  });

  test("tampered digests and commitments are refused", () => {
    const capsule = glaux.buildCapsule(recorded());
    const refused = (edit, expected = "capsule-mismatch") => {
      const copy = structuredClone(capsule);
      edit(copy);
      assert.throws(() => glaux.verifyCapsuleOffline(frameOf(canon(copy))), code(expected));
    };
    refused((c) => (c.lineage[1].checkpoint_digest = word(1)));
    refused((c) => (c.lineage[1].commitment = word(1)));
    refused((c) => (c.capsule_digest = word(1)));
    refused((c) => (c.head_digest = word(1)));
    refused((c) => (c.genesis_commitment = word(1)));
    refused((c) => c.lineage.pop());
    refused((c) => {
      c.lineage[0].state_commitment = c.lineage[0].commitment;
      delete c.lineage[0].commitment;
    }, "missing-field");
    refused((c) => (c.schema = "glaux.recovery-capsule.v2"), "unknown-schema");
    refused((c) => (c.extra = 1), "unknown-field");
    refused((c) => (c.lineage = []), "bad-capsule");
  });

  test("only the canonical form of a frame is read", () => {
    const capsule = glaux.buildCapsule(recorded());
    const text = canon(capsule);
    const refused = (frame, expected = "bad-capsule") => assert.throws(() => glaux.decodeCapsule(frame), code(expected));
    refused(frameOf(JSON.stringify(capsule, null, 1)));
    refused(frameOf('{"b":1,"a":2}'), "missing-field");
    refused(frameOf('{"a":1,"a":1}'));
    refused(frameOf('{"__proto__":1}'));
    refused(frameOf('{"constructor":1}'));
    refused(frameOf('{"a":-1}'));
    refused(frameOf('{"a":1.5}'));
    refused(frameOf('{"a":01}'));
    refused(frameOf('{"a":1' + "0".repeat(78) + "}"));
    refused(frameOf(text.replace('"protocol_version":"0.6.0"', '"protocol_version":"\\u00E9"')));
    refused(frameOf('{"a":"\u00e9"}'));
    refused(frameOf("[".repeat(65) + "]".repeat(65)));
    refused(frameOf(text + " "));
    refused(frameOf(text, "GLXD"));
    refused(frameOf(text).subarray(0, 7));
    refused(new Uint8Array([...frameOf(text), 0x20]));
    refused(frameOf(text).subarray(0, -1));
    const large = new Uint8Array(glaux.MAX_CAPSULE_FRAME_BYTES + 1);
    large.set(glaux.CAPSULE_MAGIC);
    refused(large, "too-long");
    const oversize = { ...capsule, descriptor: { ...capsule.descriptor, protocol_version: "x".repeat(glaux.MAX_CAPSULE_FRAME_BYTES) } };
    assert.throws(() => glaux.encodeCapsule(oversize), code("too-long"));
  });

  test("encoding requires a plain capsule and dense lineage with data properties", () => {
    const capsule = glaux.buildCapsule(recorded());
    const [birth, ...rest] = capsule.lineage;
    const getter = { get() { assert.fail("an accessor was invoked"); }, enumerable: true };
    const withPrototype = (value) => Object.assign(Object.create({}), value);
    const nullPrototype = (value) => Object.assign(Object.create(null), value);
    const sparse = [...capsule.lineage];
    delete sparse[0];
    const lineageCases = [sparse, Object.assign([...capsule.lineage], { extra: true }),
      Object.defineProperty([...capsule.lineage], "0", getter), [withPrototype(birth), ...rest],
      [Object.defineProperty({ ...birth }, "kind", getter), ...rest]];
    for (const invalid of [withPrototype(capsule), Object.defineProperty({ ...capsule }, "account", getter),
      ...lineageCases.map((lineage) => ({ ...capsule, lineage }))]) {
      assert.throws(() => glaux.encodeCapsule(invalid), code("bad-capsule"));
    }
    const plain = nullPrototype({ ...capsule, lineage: [nullPrototype(birth), ...rest] });
    assert.deepEqual(glaux.encodeCapsule(plain), glaux.encodeCapsule(capsule));
  });

  test("canonical text sorts keys and escapes everything above ASCII", () => {
    const value = { b: "\u00e9\u007f\ud83d\ude00", a: [true, null, 1n << 200n] };
    const text = `{"a":[true,null,${1n << 200n}],"b":"\\u00e9\\u007f\\ud83d\\ude00"}`;
    assert.equal(glaux.canonicalJson(value), text);
    assert.equal(glaux.canonicalJson({ a: "\b\t\n\f\r\"\\" }), '{"a":"\\b\\t\\n\\f\\r\\\"\\\\"}');
  });

  test("more than 256 steps are refused", () => {
    const long = recorded((d) => (d.updates = Array(257).fill(d.updates[0])));
    assert.throws(() => glaux.buildCapsule(long), code("too-long"));
    const capsule = { ...glaux.buildCapsule(recorded()), lineage: Array(258).fill({}) };
    assert.throws(() => glaux.verifyCapsuleOffline(frameOf(canon(capsule))), code("too-long"));
  });

  test("capsule decode checks derived fields even after recomputing the envelope digest", () => {
    const capsule = glaux.buildCapsule(recorded());
    const { capsule_digest, ...body } = capsule;
    body.lineage[0].checkpoint_digest = word(1);
    const frame = frameOf(canon({ ...body, capsule_digest: capsuleHash("capsule", body) }));
    assert.throws(() => glaux.decodeCapsule(frame), code("capsule-mismatch"));
  });

  test("capsule replay rejects snapshots outside its history", () => {
    const badSnapshot = {
      chain_id: 1, block_number: 1, block_hash: word(1), update_nonce: 2, pq_epoch: 0,
      commitment: FINAL_C, pq_root: word(1), mode_pq: false,
    };
    assert.throws(() => glaux.buildCapsule(recorded((d) => (d.snapshots = [badSnapshot]))), code("state-mismatch"));
    const invalidHex = recorded((d) => (d.birth.segment_bytes = "0x" + BIRTH.slice(2).toUpperCase()));
    assert.throws(() => glaux.buildCapsule(invalidHex), code("bad-capsule"));
  });
});

// Reconstruct the recorded GlauxAccount runtime by applying the constructor's immutable writes.
const implementationRuntime = (() => {
  const { calldata, constructor_args: args } = manifest.steps.find(({ role }) => role === "I");
  const { runtime_bytes: size } = manifest.chains["ethereum-sepolia"].steps.find(({ role }) => role === "I");
  const end = calldata.length - args.length * 64;
  const runtime = Buffer.from(calldata.slice(end - size * 2, end), "hex");
  const [fallback, cold, checks] = args;
  const immutables = [
    [glaux.INIT_HASH, [0x05d9, 0x10c5, 0x1617, 0x2fd3, 0x311e, 0x3376]],
    [fallback, [0x2b75]],
    [cold, [0x07fa]],
    [checks, [0x09e3, 0x1756, 0x20c7, 0x266f]],
  ];
  for (const [value, offsets] of immutables) {
    const immutable = Buffer.from(word(value).slice(2), "hex");
    for (const offset of offsets) immutable.copy(runtime, offset);
  }
  return "0x" + runtime.toString("hex");
})();

/** A node that also answers eth_getStorageAt and the named block tags. */
function anchorNode({
  chainId = 11155111, account = ACCOUNT, runtime = glaux.cloneRuntime(IMPLEMENTATION), state, root = ZERO32,
  moduleWord = ZERO32, moduleHash = ZERO32, policyHash = ZERO32, codes = {}, blockHash, timestamp, head,
} = {}) {
  const node = mockNode({
    chainId,
    codes: { [IMPLEMENTATION]: implementationRuntime, [account]: runtime, ...codes },
    ...(blockHash ? { blockHash } : {}),
    ...(head === undefined ? {} : { head }),
  });
  const storage = {
    [glaux.STATE_SLOT]: state ?? stateWord({ commitment: FINAL_C, updateNonce: 2 }),
    [glaux.PQ_ROOT_SLOT]: root,
    [glaux.MODULE_SLOT]: moduleWord,
    [glaux.MODULE_HASH_SLOT]: moduleHash,
    [glaux.INIT_POLICY_SLOT]: policyHash,
  };
  return (method, params) => {
    if (method === "eth_getStorageAt") return storage[params[1]];
    const named = method === "eth_getBlockByNumber" && ["finalized", "safe"].includes(params[0]);
    const result = node(method, named ? ["latest", false] : params);
    if (method === "eth_getBlockByNumber" && timestamp !== undefined) result.timestamp = timestamp;
    return result;
  };
}

const CORE_RUNTIME = "0x6000";
const CORE = { target: "0x" + "cc".repeat(20), codeHash: glaux.keccakHex(CORE_RUNTIME) };
const moduleWordFor = (address, epoch) => word(BigInt(address) | (BigInt(epoch) << 160n));
const upgradedNode = (more = {}) => ({
  state: stateWord({ commitment: FINAL_C, updateNonce: 2, upgraded: true }),
  moduleWord: moduleWordFor(CORE.target, 1), moduleHash: CORE.codeHash, codes: { [CORE.target]: CORE_RUNTIME },
  ...more,
});

/**
 * A page on Ethereum Sepolia. `first` answers for the RPC of panel 1 and `second`, if any, for a second RPC in panel 7.
 * The clock of the page stands `age()` seconds after the time of the mocked blocks.
 */
function livePage(t, { first = anchorNode(), second, age = () => 60, account, requests } = {}) {
  const [a, b] = [first, second ?? first].map((handler) => mockFetch(handler, requests));
  t.mock.method(globalThis, "fetch", (url, init) => (url.startsWith("https://b.example/") ? b : a)(url, init));
  t.mock.method(Date, "now", () => (NODE_TIME + age()) * 1000);
  const get = mockPage();
  get("chain").value = "ethereum-sepolia";
  get("chain").dispatchEvent(new Event("change"));
  get("chain-id").value = "";
  if (account !== undefined) get("account").value = account;
  if (second) get("capsule-rpc-b").value = "https://b.example/";
  return get;
}
/** Loads a capsule file into panel 7 and returns the text of the offline result. */
function loadCapsule(get, descriptor = recorded()) {
  const frame = glaux.encodeCapsule(glaux.buildCapsule(descriptor));
  get("capsule-file").files = [{ size: frame.length, arrayBuffer: async () => frame.buffer }];
  get("capsule-file").dispatchEvent(new Event("change"));
  return settled(get("capsule-output"));
}
/** Runs the live check of panel 7 and returns its output element. */
async function liveCheck(get) {
  get("capsule-form").dispatchEvent(new Event("submit"));
  await settled(get("capsule-live-output"));
  return get("capsule-live-output");
}
/** The class and the text of the verdict badge. */
const badgeOf = (output) => {
  const badge = findElement(output, (node) => node.className?.startsWith("badge "));
  return [badge?.className, badge?.children[0]];
};
/** The text of everything shown in green. */
const greens = (node) => typeof node === "string" ? [] :
  [...(/\bgood\b/.test(node.className ?? "") ? [textOf(node)] : []), ...node.children.flatMap((child) => greens(child))];
/** The recorded history under a deployment of somebody else's choosing. */
const CUSTOM_IMPLEMENTATION = "0x" + "91".repeat(20);
const customDeployment = () => recorded((d) => {
  d.deployment.implementation = CUSTOM_IMPLEMENTATION;
  d.deployment.init_hash = glaux.cloneInitHash(CUSTOM_IMPLEMENTATION);
  d.account = glaux.create2Address(d.birth.commitment, d.deployment.init_hash);
});

describe("capsule implementation runtime pin", () => {
  for (const [mode, count] of [["single RPC", 1], ["dual RPC", 2]]) {
    for (const [label, runtime] of [
      ["wrong", "0x6000"],
      ["empty", "0x"],
      ["EIP-7702 delegated", "0xef0100" + "11".repeat(20)],
    ]) {
      test(`${mode} refuses ${label} implementation runtime`, async (t) => {
        const node = anchorNode({ codes: { [IMPLEMENTATION]: runtime } });
        const get = livePage(t, { first: node, second: count === 2 ? node : undefined, account: ACCOUNT });
        await loadCapsule(get);
        const output = await liveCheck(get);
        assert.notEqual(badgeOf(output)[1], "live_fresh");
        assert.deepEqual(greens(output), []);
        assert.match(textOf(output), /GlauxAccount runtime code does not match the v0\.6\.0 pin/);
      });
    }

    test(`${mode} accepts pinned implementation runtime at the checked block`, async (t) => {
      const { runtime_codehash: pin } = manifest.steps.find(({ role }) => role === "I");
      assert.equal(glaux.keccakHex(implementationRuntime), pin);
      const requests = [];
      const first = anchorNode({ blockHash: word });
      const second = count === 2 ? anchorNode({ head: LAST + 1, blockHash: word }) : undefined;
      const get = livePage(t, { first, second, account: ACCOUNT, requests });
      await loadCapsule(get);
      assert.deepEqual(badgeOf(await liveCheck(get)), ["badge good", "live_fresh"]);
      const reads = requests.filter(({ method, params }) => method === "eth_getCode" && params[0] === IMPLEMENTATION);
      const selector = { blockHash: word(LAST), requireCanonical: true };
      assert.deepEqual(reads.map(({ params }) => params), Array(count).fill([IMPLEMENTATION, selector]));
      assert.equal(new Set(reads.map(({ url }) => url)).size, count);
    });
  }

  test("dual RPC refuses disagreement on implementation runtime", async (t) => {
    const get = livePage(t, {
      second: anchorNode({ codes: { [IMPLEMENTATION]: "0x6001" } }),
      account: ACCOUNT,
    });
    await loadCapsule(get);
    const output = await liveCheck(get);
    assert.deepEqual(badgeOf(output), ["badge bad", "mismatch"]);
    assert.deepEqual(greens(output), []);
    assert.match(textOf(output), /implementation runtime/);
  });
});

describe("anchors and freshness", () => {
  const verify = (descriptor) => glaux.verifyCapsuleOffline(glaux.encodeCapsule(glaux.buildCapsule(descriptor)));
  const read = (node, more = {}) => glaux.readAnchor(rpcFor(anchorNode(node)), { account: more.account ?? ACCOUNT, ...more });
  const judged = async (verified, node) => {
    const verdict = glaux.judgeCapsuleAgainstAnchor(verified, await read(node, { account: verified.account }));
    assert.equal(verdict.signatures_checked, false);
    assert.equal(verdict.fresh, verdict.status === "live_fresh");
    return [verdict.status, verdict.reason];
  };

  test("the block tags finalized and safe are read", async () => {
    for (const tag of ["finalized", "safe", "latest"]) {
      const block = await glaux.readBlock(rpcFor(anchorNode()), tag);
      assert.equal(block.number, LAST, tag);
    }
    const stale = rpcFor(() => ({ number: "0x1", hash: word(1), timestamp: "0x1" }));
    await assert.rejects(glaux.readBlock(stale, "0x2"), kind("shape"));
    await assert.rejects(glaux.readBlock(stale, "pending"), kind("shape"));
    await assert.rejects(glaux.pinBlock(stale, { blockTag: "pending" }), code("bad-range"));
  });

  test("invalid block selectors are refused before contacting the RPC", async () => {
    const requests = [];
    const rpc = rpcFor(anchorNode(), { requests });
    await assert.rejects(glaux.pinBlock(rpc, { toBlock: LAST, blockTag: "safe" }), code("bad-range"));
    await assert.rejects(glaux.readBlock(rpc, "https://rpc.example/?key=sentinel"), kind("shape"));
    assert.deepEqual(requests, []);
  });

  test("an anchor reads the storage of the pinned block", async () => {
    const requests = [];
    const anchor = await glaux.readAnchor(rpcFor(anchorNode(), { requests }), { account: ACCOUNT });
    assert.equal(requests[1].params[0], "finalized");
    const slotsRead = requests.filter(({ method }) => method === "eth_getStorageAt");
    const selector = { blockHash: anchor.block.hash, requireCanonical: true };
    assert.deepEqual(slotsRead.map(({ params }) => params), [
      [ACCOUNT, glaux.STATE_SLOT, selector], [ACCOUNT, glaux.PQ_ROOT_SLOT, selector], [ACCOUNT, glaux.MODULE_SLOT, selector],
      [ACCOUNT, glaux.MODULE_HASH_SLOT, selector], [ACCOUNT, glaux.INIT_POLICY_SLOT, selector],
    ]);
    assert.deepEqual(requests.filter(({ method }) => method === "eth_getCode").map(({ params }) => params), [
      [ACCOUNT, selector], [IMPLEMENTATION, selector],
    ]);
    assert.deepEqual(requests.slice(-2).map(({ method }) => method), ["eth_getBlockByNumber", "eth_chainId"]);
    assert.deepEqual([anchor.anchored, anchor.state.updateNonce], [true, 2]);
  });

  test("an anchor is refused for other code, a reorganisation or an unexpected block", async () => {
    for (const runtime of ["0xef0100" + "11".repeat(20), "0xef01", "0x6000", glaux.cloneRuntime(ACCOUNT)]) {
      await assert.rejects(read({ runtime }), code("wrong-state"), runtime);
    }
    await assert.rejects(read({ runtime: "0x" }), kind("shape"));
    let calls = 0;
    await assert.rejects(read({ blockHash: () => word(++calls) }), kind("shape"));
    await assert.rejects(read({}, { expectedBlockHash: word(1) }), kind("shape"));
    await assert.rejects(read({}, { expectedChainId: 84532 }), code("chain-mismatch"));
    await assert.rejects(read({ chainId: 17000 }), code("wrong-deployment"));
  });

  test("a failed anchor preserves its input error without rechecking the block or chain", async () => {
    for (const [options, expected] of [
      [{ runtime: "0x6000" }, "wrong-state"],
      [{ chainId: 17000 }, "wrong-deployment"],
    ]) {
      const requests = [];
      let blockReads = 0;
      const node = anchorNode({ ...options, blockHash: () => word(++blockReads) });
      await assert.rejects(glaux.readAnchor(rpcFor(node, { requests }), { account: ACCOUNT }), code(expected));
      assert.deepEqual(
        requests.map(({ method }) => method).filter((method) => ["eth_chainId", "eth_getBlockByNumber"].includes(method)),
        ["eth_chainId", "eth_getBlockByNumber"],
      );
    }
  });

  test("the verdict follows the live state", async () => {
    const verified = verify(recorded());
    const at = (options, more = {}) => judged(verified, { state: stateWord(options), ...more });
    const step = (i, more = {}) => ({ commitment: verified.lineage[i].commitment, updateNonce: i, ...more });
    assert.deepEqual(await at(step(2)), ["live_fresh", undefined]);
    assert.deepEqual(await at(step(1)), ["chain_lagging", undefined]);
    assert.deepEqual(await at(step(0)), ["chain_lagging", undefined]);
    assert.deepEqual(await judged(verified, { runtime: "0x", state: ZERO32 }),
      ["unanchored_counterfactual", undefined]);
    assert.deepEqual(await at(step(2, { updateNonce: 3 })), ["stale_against_chain", "on-chain updateNonce is ahead of capsule head"]);
    const diverged = ["diverged_from_chain", "the chain holds a state that the signed history of the capsule does not reach"];
    assert.deepEqual(await at(step(2, { commitment: BIRTH_C })), diverged);
    assert.deepEqual(await at(step(2), { root: word(1) }), diverged);
    assert.deepEqual(await at(step(2, { modePq: true })), diverged);
    assert.equal(glaux.judgeCapsuleAgainstAnchor(verified).status, "offline_unverified_freshness");
    const other = { chainId: 1, account: IMPLEMENTATION, block: { number: 1, hash: word(1) } };
    assert.throws(() => glaux.judgeCapsuleAgainstAnchor(verified, other), code("other-account"));
  });

  test("same-chain snapshots constrain anchors at older and newer blocks", async () => {
    const snapshot = {
      chain_id: 11155111, block_number: 1000, block_hash: word(1000), update_nonce: 2, pq_epoch: 0,
      commitment: FINAL_C, pq_root: ZERO32, mode_pq: false,
    };
    const withSnapshot = (changes) => verify(recorded((d) => (d.snapshots = [{ ...snapshot, ...changes }])));
    const verified = withSnapshot();
    const prev = stateWord({ commitment: verified.lineage[1].commitment, updateNonce: 1 });
    const cases = [
      ["lost anchor", verified, { head: 1001, runtime: "0x", state: ZERO32 }, "diverged_from_chain"],
      ["cleared MODE_PQ", withSnapshot({ mode_pq: true }), { head: 1001 }, "diverged_from_chain"],
      ["regressed nonce", verified, { head: 1001, state: prev }, "diverged_from_chain"],
      ["ahead of newer snapshot", withSnapshot({ update_nonce: 1, commitment: verified.lineage[1].commitment }),
        { head: 999 }, "diverged_from_chain"],
      ["older and behind", verified, { head: 999, state: prev }, "chain_lagging"],
      ["newer and current", verified, { head: 1001 }, "live_fresh"],
    ];
    for (const [label, capsule, node, expected] of cases) assert.equal((await judged(capsule, node))[0], expected, label);
  });

  test("an upgraded core has to match the record in the capsule", async () => {
    const snapshot = {
      chain_id: 11155111, block_number: 1, block_hash: word(1), update_nonce: 2, pq_epoch: 0, commitment: FINAL_C,
      pq_root: ZERO32, mode_pq: false,
      upgrade: {
        epoch: 1, target: CORE.target, code_hash: CORE.codeHash, scheme: glaux.ZERO_ADDRESS, scheme_epoch: 0,
        scheme_code_hash: ZERO32, publication_key: ZERO32,
      },
    };
    const known = verify(recorded((d) => (d.snapshots = [snapshot])));
    const stale = ["stale_against_chain", "the on-chain core upgrade is ahead of every upgrade the capsule records"];
    assert.deepEqual(await judged(verify(recorded()), upgradedNode()), stale);
    assert.deepEqual(await judged(known, upgradedNode()), ["live_fresh", undefined]);
    assert.equal((await judged(known, {}))[0], "diverged_from_chain");
    assert.deepEqual(await judged(known, { head: 0 }), ["chain_lagging", undefined]);
    assert.deepEqual(await judged(known, upgradedNode({ moduleWord: moduleWordFor(CORE.target, 2) })), stale);
    const conflicting = verify(recorded((d) => (d.snapshots = [{ ...snapshot, upgrade: { ...snapshot.upgrade, code_hash: word(8) } }])));
    assert.equal((await judged(conflicting, upgradedNode()))[0], "diverged_from_chain");
    const epoch2 = { ...snapshot, block_number: LAST, block_hash: word(LAST), upgrade: { ...snapshot.upgrade, epoch: 2 } };
    const upgradedTwice = verify(recorded((d) => (d.snapshots = [snapshot, epoch2])));
    assert.equal((await judged(upgradedTwice, upgradedNode({ head: LAST, blockHash: () => word(LAST) })))[0], "diverged_from_chain");
    assert.equal((await judged(known, upgradedNode({ head: 1, blockHash: () => word(1), moduleWord: moduleWordFor(CORE.target, 2) })))[0],
      "diverged_from_chain");
    const { upgrade: _omitted, ...legacySnapshot } = { ...snapshot, block_number: LAST + 10, block_hash: word(LAST + 10) };
    const withLegacy = verify(recorded((d) => (d.snapshots = [snapshot, legacySnapshot])));
    assert.deepEqual(await judged(withLegacy, upgradedNode()), ["live_fresh", undefined]);
    const withExplicitBase = verify(recorded((d) => (d.snapshots = [
      { ...snapshot, chain_id: 84532 },
      { ...legacySnapshot, upgrade: null },
    ])));
    assert.equal((await judged(withExplicitBase, upgradedNode()))[0], "diverged_from_chain");
  });

  test("a stored core record is refused when the runtime at the pinned block differs", async () => {
    await assert.rejects(read(upgradedNode({ codes: { [CORE.target]: "0x6001" } })), code("wrong-state"));
  });

  test("a different classical policy or a conflicting pinned snapshot never reads fresh", async () => {
    const fixture = moduleCertificateFixture();
    const verified = verify(fixture.descriptor);
    const node = {
      account: verified.account, root: fixture.secondRoot,
      state: stateWord({ commitment: verified.head.commitment, updateNonce: 1 }),
      moduleWord: moduleWordFor(TEST_MODULE.module, 1), moduleHash: TEST_MODULE.codeHash, policyHash: TEST_MODULE.initPolicyHash,
    };
    assert.deepEqual(await judged(verified, node), ["live_fresh", undefined]);
    assert.deepEqual(await judged(verified, { ...node, policyHash: word(1) }),
      ["diverged_from_chain", "the on-chain policy module differs from the signed configuration"]);
    const withSnapshot = verify(recorded((d) => (d.snapshots = [{
      chain_id: 11155111, block_number: LAST, block_hash: word(1), update_nonce: 2, pq_epoch: 0,
      commitment: FINAL_C, pq_root: ZERO32, mode_pq: false,
    }])));
    assert.deepEqual(await judged(withSnapshot, {}), ["diverged_from_chain", "the capsule and provider disagree on the pinned block hash"]);
  });

  for (const [slot, field, policyField, value] of [
    ["MODULE_SLOT", "moduleWord", "address", TEST_MODULE.module],
    ["MODULE_HASH_SLOT", "moduleHash", "codeHash", word(1)],
    ["INIT_POLICY_SLOT", "policyHash", "initPolicyHash", word(1)],
  ]) {
    test(`the RPC reads ${slot} at update nonce zero and rejects a stray value`, async () => {
      const verified = verify(recorded((d) => (d.updates = [])));
      const node = { state: stateWord({ commitment: BIRTH_C }), moduleWord: ZERO32 };
      const clean = await read(node, { policyThrough: 0 });
      assert.deepEqual(clean.policy, { address: glaux.ZERO_ADDRESS, epoch: 0, codeHash: ZERO32, initPolicyHash: ZERO32 });
      assert.equal(glaux.judgeCapsuleAgainstAnchor(verified, clean).status, "live_fresh");
      const stray = await read({ ...node, [field]: word(value) }, { policyThrough: 0 });
      assert.equal(stray.policy[policyField], value);
      assert.equal(glaux.judgeCapsuleAgainstAnchor(verified, stray).status, "diverged_from_chain");
    });
  }

  test("the capsule judges an independently supplied policy record at update nonce zero", async () => {
    const verified = verify(recorded((d) => (d.updates = [])));
    const anchor = await read({ state: stateWord({ commitment: BIRTH_C }) });
    const policy = { address: glaux.ZERO_ADDRESS, epoch: 0, codeHash: ZERO32, initPolicyHash: ZERO32 };
    assert.equal(glaux.judgeCapsuleAgainstAnchor(verified, { ...anchor, policy }).status, "live_fresh");
    for (const field of ["codeHash", "initPolicyHash"]) {
      const inconsistent = { ...anchor, policy: { ...policy, [field]: word(1) } };
      const { status, reason } = glaux.judgeCapsuleAgainstAnchor(verified, inconsistent);
      assert.deepEqual([status, reason], ["diverged_from_chain", "the on-chain policy module differs from the signed configuration"]);
    }
  });

  const snapshotAt = (entry, modePq, block = LAST - 1) => ({
    chain_id: 11155111, block_number: block, block_hash: word(block), mode_pq: modePq,
    update_nonce: entry.update_nonce, pq_epoch: entry.pq_epoch, commitment: entry.commitment, pq_root: entry.pq_root,
  });

  test("an older migrated snapshot bounds the frozen commitment from above", async () => {
    const { descriptor } = moduleCertificateFixture();
    const [, before, after] = verify(descriptor).lineage;
    const snapshot = snapshotAt(before, true);
    const verified = verify({ ...descriptor, snapshots: [snapshot] });
    const node = (entry) => ({ account: descriptor.account, root: after.pq_root,
      state: stateWord({ commitment: entry.commitment, updateNonce: after.update_nonce, modePq: true }) });
    assert.equal((await judged(verified, node(before)))[0], "live_fresh");
    assert.deepEqual(await judged(verified, node(after)),
      ["diverged_from_chain", "the chain holds a state that the signed history of the capsule does not reach"]);
    const otherChain = verify({ ...descriptor, snapshots: [{ ...snapshot, chain_id: 84532 }] });
    assert.equal((await judged(otherChain, node(after)))[0], "live_fresh");
  });

  test("an older classical snapshot bounds the frozen commitment from below", async () => {
    const { descriptor } = moduleCertificateFixture();
    const [, before, after] = verify(descriptor).lineage;
    const pinned = snapshotAt(after, true, LAST);
    const withEarlier = (entry) => verify({ ...descriptor, snapshots: [snapshotAt(entry, false), pinned] });
    const node = (entry) => ({ account: descriptor.account, root: after.pq_root, blockHash: word,
      state: stateWord({ commitment: entry.commitment, updateNonce: after.update_nonce, modePq: true }) });
    assert.equal((await judged(withEarlier(after), node(after)))[0], "live_fresh");
    assert.equal((await judged(withEarlier(before), node(before)))[0], "live_fresh");
    assert.deepEqual(await judged(withEarlier(after), node(before)),
      ["diverged_from_chain", "the chain holds a state that the signed history of the capsule does not reach"]);
  });

  test("the classical update nonce cannot advance after an older migrated snapshot", async () => {
    const { descriptor } = moduleCertificateFixture();
    const [birth, updated, after] = verify(descriptor).lineage;
    const withEarlier = (entry) => verify({ ...descriptor, snapshots: [snapshotAt(entry, true)] });
    const node = { account: descriptor.account, root: after.pq_root,
      state: stateWord({ commitment: updated.commitment, updateNonce: after.update_nonce, modePq: true }) };
    assert.equal((await judged(withEarlier(updated), node))[0], "live_fresh");
    assert.deepEqual(await judged(withEarlier(birth), node),
      ["diverged_from_chain", "the live state holds a classical update after an older snapshot records the migration"]);
  });

  test("commuted PQ certificates and MIGRA use the SDK freshness rules", async () => {
    const { descriptor, certificate, next, firstRoot, secondRoot, commitmentAt } = moduleCertificateFixture();
    const verified = verify(descriptor);
    const readFor = (node) => read(node, { account: verified.account });
    const commuted = await readFor({ account: verified.account, root: secondRoot,
      state: stateWord({ commitment: commitmentAt(secondRoot) }) });
    const lagging = glaux.judgeCapsuleAgainstAnchor(verified, commuted);
    assert.deepEqual([lagging.status, lagging.matchedLineageIndex, lagging.aheadByUpdates, lagging.aheadByPqEpochs],
      ["chain_lagging", 0, 1, 0]);

    const migrated = await readFor({ account: verified.account, root: secondRoot,
      state: stateWord({ commitment: commitmentAt(firstRoot, word(1)), updateNonce: 1, modePq: true }) });
    assert.equal(glaux.judgeCapsuleAgainstAnchor(verified, migrated).status, "stale_against_chain");
    const tail = "0x" + hexOf(2, 4) + joinHex(...next, glaux.ZERO_ADDRESS, ZERO32, ZERO32) + PQ_LEG(0, "11") + PQ_LEG(1, "33");
    const migration = glaux.encodeMigraCalldata([{ hex: certificate }], tail);
    const withMigration = verify({ ...descriptor, migra: migration });
    assert.equal(glaux.judgeCapsuleAgainstAnchor(withMigration, migrated).status, "live_fresh");
    const premature = await readFor({ account: verified.account, root: secondRoot,
      state: stateWord({ commitment: commitmentAt(firstRoot), modePq: true }) });
    assert.equal(glaux.judgeCapsuleAgainstAnchor(withMigration, premature).status, "diverged_from_chain");
  });

  test("a post-quantum account is compared by its PQ root", async () => {
    const native = nativeFixture();
    const state = (modePq) => stateWord({ modePq });
    const account = native.account;
    assert.deepEqual(await judged(verify(native.descriptor), { account, root: native.pqRoot, state: state(true) }),
      ["live_fresh", undefined]);
    assert.deepEqual(await judged(verify(native.descriptor), { account, root: native.pqRoot, state: state(false) }),
      ["diverged_from_chain", "the live state word is incompatible with a native PQ birth"]);
  });

  test("a PQ certificate is a step of its own", async () => {
    const curve = (byte) => "03" + byte.repeat(20);
    const slotsOf = (keys) => keys.map((byte) => glaux.slotHash(3, "0x" + byte.repeat(20)));
    const ids = (...bytes) => [0, 1, 2, 3].map((i) => (bytes[i] ? glaux.keyId("0x" + bytes[i].repeat(32)) : ZERO32));
    const reserves = { 1: ids("11", "22"), 2: ids("11", "33") };
    const roots = { 1: glaux.pqRoot(1, reserves[1]), 2: glaux.pqRoot(2, reserves[2]) };
    const filler = "00".repeat(64);
    const segment = "0x03" + joinHex(...slotsOf(["a1", "a2", "a3"])) + hexOf(1, 4) + joinHex(...reserves[1], ZERO32) +
      ["a1", "a2", "a3"].map((byte) => curve(byte) + filler).join("") + PQ_LEG(0, "11") + PQ_LEG(1, "22");
    const at = (root) => glaux.commitC(3, slotsOf(["a1", "a2", "a3"]), glaux.commitX(root, ZERO32));
    const account = glaux.create2Address(at(roots[1]));
    const certificate = "0x" + hexOf(1, 4) + joinHex(...reserves[1], ...reserves[2]) +
      PQ_LEG(0, "11") + PQ_LEG(1, "22") + PQ_LEG(1, "33");
    const pqChanges = [{ after_update_nonce: 0, pq_epoch: 2, key_ids: reserves[2], certificate }];
    const verified = verify(descriptorFor({ account, commitment: at(roots[1]), segment, pqChanges }));
    assert.deepEqual(verified.lineage.map(({ kind, pq_epoch: epoch, commitment }) => [kind, epoch, commitment]),
      [["birth", 1, at(roots[1])], ["pq_change", 2, at(roots[2])]]);
    const node = (epoch) => ({ account, root: roots[epoch], state: stateWord({ commitment: at(roots[epoch]) }) });
    assert.equal((await judged(verified, node(2)))[0], "live_fresh");
    assert.equal((await judged(verified, node(1)))[0], "chain_lagging");
  });

  test("the page checks a capsule file offline and then against the chain", async (t) => {
    const frame = glaux.encodeCapsule(glaux.buildCapsule(recorded()));
    const requests = [];
    t.mock.method(globalThis, "fetch", mockFetch(anchorNode(), requests));
    // The verdict depends on the age of the block, so the clock stands one minute after the mocked block.
    t.mock.method(Date, "now", () => (NODE_TIME + 60) * 1000);
    const get = mockPage();
    get("chain").value = "ethereum-sepolia";
    get("chain").dispatchEvent(new Event("change"));
    get("chain-id").value = "";
    get("capsule-file").files = [{ size: frame.length, arrayBuffer: async () => frame.buffer }];
    get("capsule-file").dispatchEvent(new Event("change"));
    const offline = await settled(get("capsule-output"));
    assert.match(offline, /offline_unverified_freshness/);
    assert.match(offline, /signatures_checked: false/);
    assert.deepEqual(requests, []);
    get("capsule-form").dispatchEvent(new Event("submit"));
    assert.match(await settled(get("capsule-live-output")), /live_fresh/);
    get("rpc-url").dispatchEvent(new Event("input"));
    assert.deepEqual(get("capsule-live-output").children, []);
  });

  test("the age of a block is judged for each tag against the clock", (t) => {
    const block = { number: 1, hash: word(1), timestamp: NODE_TIME };
    const time = new Date(NODE_TIME * 1000).toISOString();
    // The clock counts whole seconds: 999 milliseconds more do not make a block one second older.
    const at = (tag, seconds) => glaux.blockAge(block, tag, (NODE_TIME + seconds) * 1000 + 999);
    assert.deepEqual({ ...glaux.MAX_BLOCK_AGE_SECONDS }, { latest: 600, safe: 1800, finalized: 3600 });
    assert.equal(glaux.MAX_BLOCK_FUTURE_SECONDS, 300);
    for (const [tag, limit] of [["latest", 600], ["safe", 1800], ["finalized", 3600]]) {
      assert.deepEqual(at(tag, 0), { status: "current", current: true, seconds: 0, limitSeconds: limit, blockTag: tag, time });
      assert.deepEqual([at(tag, limit).status, at(tag, limit).current], ["current", true], tag);
      assert.deepEqual([at(tag, limit + 1).status, at(tag, limit + 1).current], ["stale", false], tag);
      assert.deepEqual([at(tag, -300).status, at(tag, -300).seconds], ["current", -300], tag);
      assert.deepEqual([at(tag, -301).status, at(tag, -301).current], ["future", false], tag);
    }
    // One age, three tags: only the tag decides.
    assert.deepEqual(["latest", "safe", "finalized"].map((tag) => at(tag, 601).status), ["stale", "current", "current"]);
    assert.deepEqual(["latest", "safe", "finalized"].map((tag) => at(tag, 1801).status), ["stale", "stale", "current"]);
    assert.deepEqual(["latest", "safe", "finalized"].map((tag) => at(tag, 3601).status), ["stale", "stale", "stale"]);
    assert.throws(() => glaux.blockAge(block, "pending", NODE_TIME * 1000), code("bad-range"));
    assert.throws(() => glaux.blockAge(block, "latest", Number.NaN), code("bad-clock"));
    const far = glaux.blockAge({ ...block, timestamp: 1n << 62n }, "latest", NODE_TIME * 1000);
    assert.deepEqual([far.status, far.time], ["future", undefined]);
    // Without arguments the tag is finalized and the clock is the one of the device.
    t.mock.method(Date, "now", () => (NODE_TIME + 3601) * 1000);
    assert.deepEqual([glaux.blockAge(block).status, glaux.blockAge(block).blockTag], ["stale", "finalized"]);
    assert.equal(glaux.blockAge(block, "finalized", (NODE_TIME + 3600) * 1000).status, "current");
  });

  test("a duration is written in its two largest units", () => {
    for (const [seconds, text] of [
      [0, "0 seconds"], [1, "1 second"], [59.9, "59 seconds"], [60, "1 minute"], [61, "1 minute 1 second"],
      [3600, "1 hour"], [3725, "1 hour 2 minutes"], [86400, "1 day"], [90061, "1 day 1 hour"], [525605, "6 days 2 hours"],
    ]) assert.equal(glaux.formatDuration(seconds), text);
  });

  test("the page shows the time of the block and never shows an old block as fresh", async (t) => {
    let age = 60;
    const get = livePage(t, { age: () => age, account: ACCOUNT });
    await loadCapsule(get);
    const time = new Date(NODE_TIME * 1000).toISOString();
    let output = await liveCheck(get);
    assert.deepEqual(badgeOf(output), ["badge good", "live_fresh"]);
    assert.ok(textOf(output).includes(`${time} (1 minute ago)`), textOf(output));
    for (const [tag, limit] of [["latest", 600], ["safe", 1800], ["finalized", 3600]]) {
      get("capsule-tag").value = tag;
      age = limit;
      assert.deepEqual(badgeOf(await liveCheck(get)), ["badge good", "live_fresh"], tag);
      age = limit + 1;
      output = await liveCheck(get);
      assert.deepEqual(badgeOf(output), ["badge warn", "live_unconfirmed"], tag);
      assert.deepEqual(greens(output), [], tag);
      assert.doesNotMatch(textOf(output), /live_fresh/, tag);
      assert.match(textOf(output), new RegExp(`A ${tag} block is expected to be at most ${glaux.formatDuration(limit)} old`), tag);
      assert.ok(textOf(output).includes(`${time} (${glaux.formatDuration(limit + 1)} ago)`), tag);
    }
    age = -301;
    output = await liveCheck(get);
    assert.deepEqual(badgeOf(output), ["badge warn", "live_unconfirmed"]);
    assert.deepEqual(greens(output), []);
    assert.match(textOf(output), /dated 5 minutes 1 second ahead of the clock of this device/);
  });

  test("an old block keeps a worse verdict and is reported without a capsule too", async (t) => {
    let age = 3601;
    const ahead = anchorNode({ state: stateWord({ commitment: FINAL_C, updateNonce: 3 }) });
    const get = livePage(t, { first: ahead, age: () => age, account: ACCOUNT });
    let output = await liveCheck(get);
    assert.match(textOf(output), /No capsule is loaded/);
    assert.match(textOf(output), /A finalized block is expected to be at most 1 hour old/);
    assert.deepEqual(greens(output), []);
    age = 60;
    assert.doesNotMatch(textOf(await liveCheck(get)), /expected to be at most/);
    await loadCapsule(get);
    age = 3601;
    output = await liveCheck(get);
    assert.deepEqual(badgeOf(output), ["badge bad", "stale_against_chain"]);
    assert.match(textOf(output), /A finalized block is expected to be at most 1 hour old/);
  });

  test("only the exact deployment of this release counts as pinned", async () => {
    assert.deepEqual(Object.keys(glaux.DEPLOYMENT).sort(),
      ["checks", "cold", "deployer", "entry", "implementation", "init_hash", "p256_soft", "slh_verifier"]);
    assert.equal(glaux.isPinnedDeployment({ ...glaux.DEPLOYMENT }), true);
    assert.equal(glaux.isPinnedDeployment(recorded().deployment), true);
    for (const [field, value] of Object.entries(glaux.DEPLOYMENT)) {
      const without = Object.fromEntries(Object.entries(glaux.DEPLOYMENT).filter(([key]) => key !== field));
      const changed = value.slice(0, -1) + (value.endsWith("0") ? "1" : "0");
      assert.equal(glaux.isPinnedDeployment(without), false, field);
      assert.equal(glaux.isPinnedDeployment({ ...without, [field]: changed }), false, field);
    }
    assert.equal(glaux.isPinnedDeployment({ ...glaux.DEPLOYMENT, extra: ZERO32 }), false);
    assert.equal(glaux.isPinnedDeployment(customDeployment().deployment), false);
    for (const value of [undefined, null, [], "0x"]) assert.equal(glaux.isPinnedDeployment(value), false);
    assert.equal((await read()).implementation, IMPLEMENTATION);
  });

  test("a capsule of a custom deployment is never shown as fresh", async (t) => {
    const custom = customDeployment();
    const verified = verify(custom);
    const state = stateWord({ commitment: verified.head.commitment, updateNonce: 2 });
    const clone = anchorNode({ account: verified.account, runtime: glaux.cloneRuntime(CUSTOM_IMPLEMENTATION), state });
    // The comparison itself still succeeds: the clone holds exactly what the capsule says.
    const anchor = await glaux.readAnchor(rpcFor(clone), { account: verified.account, implementation: CUSTOM_IMPLEMENTATION });
    assert.equal(anchor.implementation, CUSTOM_IMPLEMENTATION);
    assert.equal(glaux.judgeCapsuleAgainstAnchor(verified, anchor).status, "live_fresh");

    let node = clone;
    const get = livePage(t, { first: (method, params) => node(method, params), account: verified.account });
    const offline = await loadCapsule(get, custom);
    assert.match(offline, /custom, not pinned/);
    assert.match(offline, /custom deployment, not the pinned v0\.6\.0 deployment/);
    let output = await liveCheck(get);
    assert.deepEqual(badgeOf(output), ["badge warn", "live_unconfirmed"]);
    assert.deepEqual(greens(output), []);
    assert.doesNotMatch(textOf(output), /live_fresh/);
    assert.match(textOf(output), /custom deployment, not the pinned v0\.6\.0 deployment/);

    // The pinned implementation with any other contract replaced is not the pinned deployment either.
    node = anchorNode();
    get("account").value = ACCOUNT;
    const other = await loadCapsule(get, recorded((d) => (d.deployment.entry = "0x" + "92".repeat(20))));
    assert.match(other, /custom, not pinned/);
    output = await liveCheck(get);
    assert.deepEqual(badgeOf(output), ["badge warn", "live_unconfirmed"]);
    assert.deepEqual(greens(output), []);

    // The pinned deployment itself reads fresh on the same page.
    assert.match(await loadCapsule(get), /pinned v0\.6\.0/);
    assert.deepEqual(badgeOf(await liveCheck(get)), ["badge good", "live_fresh"]);
  });

  test("a capsule is held against the account in panel 1", async (t) => {
    const requests = [];
    const get = livePage(t, { account: IMPLEMENTATION, requests });
    const refused = /made for another account than the one in panel 1, so it is refused/;
    const unbound = /No account is entered in panel 1/;

    // Another account in panel 1: the file is not loaded, and nothing is read for it.
    const offline = await loadCapsule(get);
    assert.match(offline, refused);
    assert.doesNotMatch(offline, /offline_unverified_freshness/);
    assert.deepEqual(requests, []);

    // The account of the capsule in panel 1: no warning.
    get("account").value = glaux.checksumAddress(ACCOUNT);
    get("account").dispatchEvent(new Event("input"));
    assert.equal(textOf(get("capsule-output")), offline);
    assert.doesNotMatch(await loadCapsule(get), /panel 1/);
    let output = await liveCheck(get);
    assert.deepEqual(badgeOf(output), ["badge good", "live_fresh"]);
    assert.doesNotMatch(textOf(output), /panel 1/);

    // The account changes after the file was loaded: the check is made again before anything is sent.
    for (const account of [IMPLEMENTATION, "0x12", "not an address"]) {
      const sent = requests.length;
      get("account").value = account;
      output = await liveCheck(get);
      assert.match(textOf(output), refused, account);
      assert.deepEqual([badgeOf(output), greens(output)], [[undefined, undefined], []], account);
      assert.equal(requests.length, sent, account);
    }
    get("account").dispatchEvent(new Event("input"));
    assert.match(textOf(get("capsule-output")), refused);
    assert.deepEqual(get("capsule-live-output").children, []);

    // No account in panel 1: the capsule names its own account, and the page says so in both results.
    get("account").value = "";
    get("account").dispatchEvent(new Event("input"));
    assert.match(textOf(get("capsule-output")), unbound);
    assert.doesNotMatch(textOf(get("capsule-output")), refused);
    output = await liveCheck(get);
    assert.deepEqual(badgeOf(output), ["badge good", "live_fresh"]);
    assert.match(textOf(output), unbound);
    assert.match(await loadCapsule(get), unbound);

    get("account").value = ACCOUNT;
    const pending = liveCheck(get);
    get("account").value = IMPLEMENTATION;
    output = await pending;
    assert.match(textOf(output), refused);
    assert.deepEqual([badgeOf(output), greens(output)], [[undefined, undefined], []]);
  });

  test("a capsule for another account cannot be handed to panel 3", async (t) => {
    const get = livePage(t, { account: ACCOUNT });
    await loadCapsule(get);
    const account = get("account");
    const output = get("capsule-output");
    const handoff = () => findText(output, "Use in panel 3");
    assert.ok(handoff());

    account.value = IMPLEMENTATION;
    account.dispatchEvent(new Event("input"));
    assert.equal(handoff(), undefined, "a refused capsule must not offer a handoff");

    account.value = ACCOUNT;
    account.dispatchEvent(new Event("input"));
    assert.ok(handoff());
    get("package").value = "existing data";
    account.value = IMPLEMENTATION;
    handoff().click();
    assert.equal(get("package").value, "existing data");
    assert.match(textOf(output), /made for another account/);

    account.value = "";
    account.dispatchEvent(new Event("input"));
    handoff().click();
    assert.equal(JSON.parse(get("package").value).account, ACCOUNT);
  });

  test("loading a capsule invalidates a concurrent account-only result", async (t) => {
    const frame = glaux.encodeCapsule(glaux.buildCapsule(recorded()));
    t.mock.method(globalThis, "fetch", mockFetch(anchorNode()));
    const page = mockPage();
    page("chain").value = "ethereum-sepolia";
    page("chain").dispatchEvent(new Event("change"));
    page("chain-id").value = "";
    page("account").value = ACCOUNT;
    let finishRead;
    page("capsule-file").files = [{ size: frame.length, arrayBuffer: () => new Promise((resolve) => (finishRead = resolve)) }];
    page("capsule-file").dispatchEvent(new Event("change"));
    page("capsule-form").dispatchEvent(new Event("submit"));
    assert.match(await settled(page("capsule-live-output")), /No capsule is loaded/);
    finishRead(frame.buffer);
    assert.match(await settled(page("capsule-output")), /offline_unverified_freshness/);
    assert.deepEqual(page("capsule-live-output").children, []);
  });
});

describe("dual-RPC verification", () => {
  const client = (url, node, requests) => glaux.createRpc(url, { fetch: mockFetch(node, requests), sleep: async () => {} });
  const compare = (first = {}, second = {}, more = {}) =>
    glaux.verifyDualRpc(
      client("https://a.example/", anchorNode(first)),
      client("https://b.example/", anchorNode(second)),
      { account: ACCOUNT, ...more },
    );
  const fields = (result) => {
    assert.equal(result.ok, false);
    assert.equal(result.status, "mismatch");
    assert.equal(result.anchor, undefined);
    return result.diffs.map(({ field }) => field);
  };

  test("one endpoint written twice is refused before any request", async () => {
    const requests = [];
    for (const [first, second] of [
      ["https://rpc.example/x", "https://rpc.example/x"],
      ["https://rpc.example/x?key=1", "https://RPC.example./x/?key=2"],
      ["https://rpc.example", "https://RPC.example/"],
      ["https://rpc.example/x", "https://rpc.example/%78"],
      ["http://localhost:8545", "http://127.0.0.1:8545/"],
    ]) {
      const pair = [first, second].map((url) => client(url, anchorNode(), requests));
      await assert.rejects(glaux.verifyDualRpc(...pair, { account: ACCOUNT }), code("same-rpc"), second);
    }
    assert.deepEqual(requests, []);
  });

  test("two RPCs that agree give an anchor", async () => {
    const result = await compare();
    assert.equal(result.ok, true);
    assert.deepEqual(result.diffs, []);
    const verified = glaux.verifyCapsuleOffline(glaux.encodeCapsule(glaux.buildCapsule(recorded())));
    assert.equal(glaux.judgeCapsuleAgainstAnchor(verified, result.anchor).status, "live_fresh");
  });

  const blocksAsked = (requests) =>
    requests.filter(({ method }) => method === "eth_getBlockByNumber").map(({ params }) => params[0]);

  test("the second RPC resolves the tag itself instead of taking the block of the first", async () => {
    const requests = [];
    await glaux.verifyDualRpc(
      client("https://a.example/", anchorNode()),
      client("https://b.example/", anchorNode(), requests),
      { account: ACCOUNT },
    );
    assert.deepEqual(blocksAsked(requests), ["finalized", glaux.quantity(LAST)]);
  });

  test("each RPC resolves the tag by itself, and both are read at the lower block", async () => {
    for (const tag of ["finalized", "safe", "latest"]) {
      for (const heads of [[LAST, LAST - 2], [LAST - 2, LAST], [LAST, LAST]]) {
        const requests = [[], []];
        const [first, second] = heads.map((head, i) => client(`https://${"ab"[i]}.example/`, anchorNode({ head }), requests[i]));
        const result = await glaux.verifyDualRpc(first, second, { account: ACCOUNT, blockTag: tag });
        const pinned = Math.min(...heads);
        const label = `${tag} ${heads}`;
        assert.equal(result.ok, true, label);
        assert.deepEqual([result.block.number, result.anchor.block.number], [pinned, pinned], label);
        const selector = { blockHash: result.block.hash, requireCanonical: true };
        heads.forEach((head, i) => {
          // The tag, then the lower block if this RPC is ahead of it, then the same block again after the reads.
          const again = Array(head === pinned ? 1 : 2).fill(glaux.quantity(pinned));
          assert.deepEqual(blocksAsked(requests[i]), [tag, ...again], label);
          const reads = requests[i].filter(({ method }) => ["eth_getStorageAt", "eth_getCode"].includes(method));
          assert.ok(reads.length >= 3, label);
          for (const { params } of reads) assert.deepEqual(params.at(-1), selector, label);
        });
      }
    }
  });

  test("an RPC far behind the other is refused, whichever of the two it is", async () => {
    const drift = glaux.MAX_DUAL_RPC_BLOCK_DRIFT;
    assert.equal(drift, 64);
    for (const tag of ["finalized", "safe", "latest"]) {
      for (const heads of [[LAST - 500, LAST], [LAST, LAST - 500], [LAST - drift - 1, LAST], [LAST, LAST - drift - 1]]) {
        const requests = [];
        const [first, second] = heads.map((head, i) => client(`https://${"ab"[i]}.example/`, anchorNode({ head }), requests));
        const result = await glaux.verifyDualRpc(first, second, { account: ACCOUNT, blockTag: tag });
        const label = `${tag} ${heads}`;
        assert.deepEqual(fields(result), ["block.number"], label);
        assert.deepEqual([result.reason, result.diffs[0].a, result.diffs[0].b, result.block], ["block-drift", ...heads, undefined], label);
        // Each RPC was asked for the tag, and nothing about the account was read from either.
        assert.deepEqual(blocksAsked(requests), [tag, tag], label);
        assert.deepEqual(requests.filter(({ method }) => !["eth_chainId", "eth_getBlockByNumber"].includes(method)), [], label);
      }
      // At the limit the lower block is still compared.
      for (const heads of [[LAST - drift, LAST], [LAST, LAST - drift]]) {
        const result = await compare({ head: heads[0] }, { head: heads[1] }, { blockTag: tag });
        assert.deepEqual([result.ok, result.block.number], [true, LAST - drift], `${tag} ${heads}`);
      }
    }
  });

  test("a stale first RPC cannot have an honest second RPC confirm an old block", async () => {
    // The capsule ends at the first update. The account has since moved on to the second.
    const outdated = glaux.verifyCapsuleOffline(glaux.encodeCapsule(glaux.buildCapsule(recorded((d) => d.updates.pop()))));
    const past = { head: LAST - 500, state: stateWord({ commitment: outdated.head.commitment, updateNonce: 1 }) };
    const [stale, earlier, present] = [anchorNode(past), anchorNode(past), anchorNode()];
    // An honest node with history: the present state at its own head, and the earlier state at the earlier block.
    const pastHash = (await glaux.readBlock(rpcFor(stale), "latest")).hash;
    const honest = (method, params) => (params.at(-1)?.blockHash === pastHash ? earlier : present)(method, params);
    const rpcs = () => [client("https://a.example/", stale), client("https://b.example/", honest)];

    // Alone, the stale RPC shows the old capsule as fresh, and the honest one shows it as out of date.
    const alone = await Promise.all(rpcs().map((rpc) => glaux.readAnchor(rpc, { account: ACCOUNT })));
    assert.deepEqual(alone.map((anchor) => glaux.judgeCapsuleAgainstAnchor(outdated, anchor).status),
      ["live_fresh", "stale_against_chain"]);
    // At the stale block the honest RPC confirms every answer of the stale one. Behind a tag it is never asked to.
    const confirmed = await glaux.verifyDualRpc(...rpcs(), { account: ACCOUNT, toBlock: LAST - 500 });
    assert.equal(glaux.judgeCapsuleAgainstAnchor(outdated, confirmed.anchor).status, "live_fresh");
    for (const sides of [rpcs(), rpcs().reverse()]) {
      for (const blockTag of ["finalized", "safe", "latest"]) {
        const result = await glaux.verifyDualRpc(...sides, { account: ACCOUNT, blockTag });
        assert.deepEqual(fields(result), ["block.number"], blockTag);
      }
    }
  });

  test("the page refuses a stale first RPC and shows nothing as fresh", async (t) => {
    const get = livePage(t, { first: anchorNode({ head: LAST - 500 }), second: anchorNode(), account: ACCOUNT });
    await loadCapsule(get);
    const output = await liveCheck(get);
    assert.deepEqual(badgeOf(output), ["badge bad", "mismatch"]);
    assert.deepEqual(greens(output), []);
    assert.doesNotMatch(textOf(output), /live_fresh|Both RPCs gave the same answers/);
    assert.ok(textOf(output).includes(`block.number: ${LAST - 500} on A, ${LAST} on B`), textOf(output));
    assert.match(textOf(output), /more than 64 blocks apart/);
  });

  test("the page accepts two RPCs a few blocks apart, and shows their agreement in green only on a current block", async (t) => {
    let age = 60;
    const get = livePage(t, { first: anchorNode({ head: LAST - 2 }), second: anchorNode(), age: () => age, account: ACCOUNT });
    await loadCapsule(get);
    let output = await liveCheck(get);
    assert.deepEqual(badgeOf(output), ["badge good", "live_fresh"]);
    assert.equal(greens(output).length, 2);
    assert.match(textOf(output), /Both RPCs gave the same answers/);
    assert.ok(textOf(output).includes(`Block ${LAST - 2} `), textOf(output));
    // Two RPCs that agree on an old block prove nothing about the present.
    age = 3601;
    output = await liveCheck(get);
    assert.deepEqual(badgeOf(output), ["badge warn", "live_unconfirmed"]);
    assert.deepEqual(greens(output), []);
    assert.match(textOf(output), /Both RPCs gave the same answers/);
  });

  test("any difference is a mismatch", async () => {
    assert.deepEqual(fields(await compare({}, { chainId: 84532 })), ["chainId"]);
    assert.deepEqual(fields(await compare({}, { blockHash: () => word(9) })), ["block.hash"]);
    assert.deepEqual(fields(await compare({}, { timestamp: "0x1" })), ["block.timestamp"]);
    assert.deepEqual(fields(await compare({}, { runtime: "0x6000" })), ["code"]);
    assert.deepEqual(fields(await compare({}, { state: stateWord({ commitment: FINAL_C, updateNonce: 3 }) })), ["STATE_SLOT"]);
    assert.deepEqual(fields(await compare({}, { root: word(1) })), ["PQ_ROOT_SLOT"]);
    const other = (more) => compare(upgradedNode(), upgradedNode(more));
    assert.deepEqual(fields(await other({ moduleWord: moduleWordFor(CORE.target, 2) })), ["MODULE_SLOT"]);
    assert.deepEqual(fields(await other({ moduleHash: word(1) })), ["MODULE_HASH_SLOT"]);
    assert.deepEqual(fields(await other({ codes: { [CORE.target]: "0x6001" } })), ["core runtime"]);
    assert.equal((await compare(upgradedNode(), upgradedNode())).ok, true);
  });

  test("dual RPC compares all classical policy slots at update nonce zero", async () => {
    const clean = { state: stateWord({ commitment: BIRTH_C }) };
    const options = { policyThrough: 0 };
    const agreed = await compare(clean, clean, options);
    assert.equal(agreed.status, "agree");
    const descriptor = recorded((d) => (d.updates = []));
    const verified = glaux.verifyCapsuleOffline(glaux.encodeCapsule(glaux.buildCapsule(descriptor)));
    assert.equal(glaux.judgeCapsuleAgainstAnchor(verified, agreed.anchor).status, "live_fresh");
    for (const [slot, changed] of [
      ["MODULE_SLOT", { moduleWord: moduleWordFor(TEST_MODULE.module, 1) }],
      ["MODULE_HASH_SLOT", { moduleHash: word(1) }],
      ["INIT_POLICY_SLOT", { policyHash: word(1) }],
    ]) {
      const result = await compare(clean, { ...clean, ...changed }, options);
      assert.deepEqual(fields(result), [slot]);
    }
  });

  test("a reorganisation between the reads is a mismatch", async () => {
    let calls = 0;
    const result = await compare({ blockHash: () => word(5) }, { blockHash: () => word(calls++ ? 6 : 5) });
    assert.deepEqual(fields(result), ["block.hash of RPC B after the reads"]);
  });

  test("results name the RPCs without their keys", async () => {
    const marker = "0123456789abcdef".repeat(2);
    const urls = [`https://a.example/v3/${marker}`, "https://b.example/?key=hunter2-hunter2"];
    for (const second of [{}, { root: word(1) }]) {
      const result = await glaux.verifyDualRpc(
        client(urls[0], anchorNode()), client(urls[1], anchorNode(second)), { account: ACCOUNT },
      );
      assert.deepEqual(result.rpcs, ["https://a.example/redacted", "https://b.example/redacted"]);
      assert.doesNotMatch(JSON.stringify(result), new RegExp(`${marker}|hunter2`));
    }
  });

  test("a partial RPC failure cannot issue an anchor or expose endpoint data", async () => {
    const first = anchorNode();
    const endpoint = "https://b.example/private-path?key=test-sentinel";
    const broken = (method, params) => {
      if (method === "eth_getStorageAt" && params[1] === glaux.PQ_ROOT_SLOT) {
        throw rpcError({ code: -32603, message: endpoint, data: endpoint });
      }
      return first(method, params);
    };
    await assert.rejects(glaux.verifyDualRpc(client("https://a.example", first), client(endpoint, broken), { account: ACCOUNT }),
      (error) => kind("rpc")(error) && !/private-path|test-sentinel/.test(JSON.stringify(error) + error.message));
  });
});

describe("wallet chain and custom-chain sending", () => {
  const CUSTOM = 17000;
  const config = {
    chainName: "Test chain", nativeCurrency: { name: "ETH", symbol: "ETH", decimals: 18 }, rpcUrls: ["https://rpc.example/"],
  };
  const walletError = (number) => Object.assign(new Error("wallet"), { code: number });

  /** A wallet on `chain` that knows the chains in `known`. */
  function chainWallet({ chain = 1, known = [1], fail = {}, stuck = false, codes = {}, callResult = "0x" } = {}) {
    const calls = [];
    return {
      calls,
      request: async ({ method, params }) => {
        calls.push([method, ...(params ?? [])]);
        if (fail[method]) throw walletError(fail[method]);
        if (method === "eth_chainId") return glaux.quantity(chain);
        if (method === "wallet_switchEthereumChain") {
          if (!known.includes(Number(params[0].chainId))) throw walletError(4902);
          if (!stuck) chain = Number(params[0].chainId);
          return null;
        }
        if (method === "wallet_addEthereumChain") {
          known.push(Number(params[0].chainId));
          return null;
        }
        if (method === "eth_requestAccounts") return ["0x" + "ca".repeat(20)];
        if (method === "eth_getCode") return codes[params[0]] ?? "0x";
        if (method === "eth_call") return callResult;
        if (method === "eth_sendTransaction") return word(1);
        return { status: "0x1" };
      },
    };
  }
  const methods = (wallet) => wallet.calls.map(([method]) => method);

  test("an unknown chain is added only from checked details", async () => {
    const without = chainWallet();
    await assert.rejects(glaux.ensureWalletChain(without, CUSTOM), code("chain-not-added"));
    assert.ok(!methods(without).includes("wallet_addEthereumChain"));

    const added = chainWallet();
    assert.equal(await glaux.ensureWalletChain(added, CUSTOM, { chainConfig: config }), CUSTOM);
    assert.deepEqual(methods(added), [
      "eth_chainId", "wallet_switchEthereumChain", "wallet_addEthereumChain", "wallet_switchEthereumChain", "eth_chainId",
    ]);
    assert.deepEqual(added.calls[2][1], { chainId: "0x4268", ...config });

    for (const [change, expected] of [
      [{ rpcUrls: ["http://rpc.example/"] }, "bad-url"],
      [{ rpcUrls: ["https:rpc.example"] }, "bad-url"],
      [{ rpcUrls: Array(1) }, "bad-url"],
      [{ rpcUrls: ["https://rpc.example/#fragment"] }, "bad-url"],
      [{ rpcUrls: [] }, "bad-chain-config"],
      [{ chainName: "" }, "bad-chain-config"],
      [{ chainName: "Chain\u202e" }, "bad-chain-config"],
      [{ nativeCurrency: { ...config.nativeCurrency, decimals: "18" } }, "bad-chain-config"],
      [{ chainId: "0x04268" }, "unknown-field"],
    ]) {
      const wallet = chainWallet();
      await assert.rejects(glaux.ensureWalletChain(wallet, CUSTOM, { chainConfig: { ...config, ...change } }), code(expected));
      assert.ok(!methods(wallet).includes("wallet_addEthereumChain"));
    }
    const loopback = chainWallet();
    await glaux.ensureWalletChain(loopback, CUSTOM, { chainConfig: { ...config, rpcUrls: ["http://localhost:8545/"] } });
    assert.equal(loopback.calls[2][1].chainId, "0x4268");
  });

  test("a declined or ineffective switch stops", async () => {
    const attempt = (options, more) => glaux.ensureWalletChain(chainWallet(options), CUSTOM, more);
    await assert.rejects(attempt({ fail: { wallet_switchEthereumChain: 4001 } }), code("wallet-declined"));
    await assert.rejects(attempt({ fail: { wallet_addEthereumChain: 4001 } }, { chainConfig: config }), code("wallet-declined"));
    await assert.rejects(attempt({ fail: { wallet_switchEthereumChain: -32603 } }), code("chain-switch-failed"));
    await assert.rejects(attempt({ known: [1, CUSTOM], stuck: true }), code("chain-mismatch"));
    const there = chainWallet({ chain: CUSTOM });
    await glaux.ensureWalletChain(there, CUSTOM);
    assert.deepEqual(methods(there), ["eth_chainId", "eth_chainId"]);
    for (const value of ["0x0", "0x04268", "17000", "0X4268", "0x-1"]) {
      await assert.rejects(glaux.ensureWalletChain({ request: async () => value }, CUSTOM), code("bad-quantity"));
    }
  });

  test("a custom chain is sent to only with all six pinned contracts", async (t) => {
    const hash = glaux.keccakHex;
    const pins = new Map(glaux.CONTRACTS.map(({ codeHash }, i) => [glaux.uintHex(i + 1, 1), codeHash]));
    t.mock.method(glaux, "keccakHex", (value) => pins.get(value) ?? hash(value));
    const codes = Object.fromEntries(glaux.CONTRACTS.map(({ address }, i) => [address.toLowerCase(), glaux.uintHex(i + 1, 1)]));
    const step = { chainId: CUSTOM, data: origin.birth.input };
    const options = { allowCustomChain: true };

    const good = chainWallet({ chain: CUSTOM, codes });
    assert.deepEqual(await glaux.sendWithWallet(good, step, options), { hash: word(1), status: "success" });

    const wrong = chainWallet({ chain: CUSTOM, codes: { ...codes, [ENTRY]: "0x6000" } });
    await assert.rejects(glaux.sendWithWallet(wrong, step, options), (error) => {
      assert.match(error.message, /GlauxEntry/);
      return code("wrong-deployment")(error);
    });
    const closed = chainWallet({ chain: CUSTOM, codes });
    await assert.rejects(glaux.sendWithWallet(closed, step), code("wrong-chain"));
    await assert.rejects(glaux.sendWithWallet(closed, step, { allowCustomChain: "true" }), code("wrong-chain"));
    for (const wallet of [wrong, closed]) assert.ok(!methods(wallet).includes("eth_sendTransaction"));
  });

  test("pasted spend calldata cannot send unless the wallet RPC preflights it", async (t) => {
    const hash = glaux.keccakHex;
    const pins = new Map(glaux.CONTRACTS.map(({ codeHash }, i) => [glaux.uintHex(i + 1, 1), codeHash]));
    t.mock.method(glaux, "keccakHex", (value) => pins.get(value) ?? hash(value));
    const codes = Object.fromEntries(glaux.CONTRACTS.map(({ address }, i) => [address.toLowerCase(), glaux.uintHex(i + 1, 1)]));
    const step = { chainId: CUSTOM, data: lagging.delivery.input };
    for (const more of [{ fail: { eth_call: 3 } }, { callResult: null }]) {
      const wallet = chainWallet({ chain: CUSTOM, codes, ...more });
      await assert.rejects(glaux.sendWithWallet(wallet, step, { allowCustomChain: true }), code("spend-preflight"));
      assert.equal(methods(wallet).at(-1), "eth_call");
      assert.ok(!methods(wallet).includes("eth_sendTransaction"));
    }
    const wallet = chainWallet({ chain: CUSTOM, codes });
    await glaux.sendWithWallet(wallet, step, { allowCustomChain: true });
    assert.deepEqual(methods(wallet).slice(-4), ["eth_call", "eth_chainId", "eth_sendTransaction", "eth_getTransactionReceipt"]);
  });

  test("a spend step is sent only on the chain it is marked for", async () => {
    const pack = glaux.parsePackage(JSON.stringify({ birth: BIRTH, blocks: [BLOCK_1, BLOCK_2] }));
    const { steps } = glaux.planTransactions(pack, freshTarget(), { spend: glaux.parseSpend(SPEND) });
    const step = steps.at(-1);
    assert.equal(step.spend.chainId, step.chainId);
    for (const chainId of [1, undefined]) {
      const wallet = chainWallet();
      await assert.rejects(glaux.sendWithWallet(wallet, { ...step, spend: { ...step.spend, chainId } }), code("chain-mismatch"));
      assert.deepEqual(wallet.calls, []);
    }
    const elsewhere = { ...glaux.parseSpend(SPEND), chainId: 1 };
    assert.throws(() => glaux.planTransactions(pack, freshTarget(), { spend: elsewhere }), code("chain-mismatch"));
  });
});
