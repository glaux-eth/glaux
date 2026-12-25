// SPDX-License-Identifier: MIT
// Read-only JSON-RPC: the client, the account probe, the deployment check and the dry run.
(function (root) {
  "use strict";
  const G = (root.GlauxRecovery = root.GlauxRecovery || {});
  const { fail, parseHex, parseQuantity, parseSafeQuantity, parseAddress } = G;

  /** kind: "network" | "timeout" | "aborted" | "rate-limit" | "http" | "rpc" | "shape" */
  class RpcError extends Error {
    constructor(kind, message, { code, reason, rangeLimited, status } = {}) {
      super(message);
      this.name = "RpcError";
      this.kind = kind;
      this.code = code;
      this.reason = reason;
      this.rangeLimited = rangeLimited;
      this.status = status;
    }
  }

  // The client can only read. Transactions leave through the wallet or through cast, never through this file.
  const READ_METHODS = new Set([
    "eth_chainId",
    "eth_getBlockByNumber",
    "eth_getCode",
    "eth_getBalance",
    "eth_getTransactionCount",
    "eth_getTransactionByHash",
    "eth_getLogs",
    "eth_call",
    "eth_estimateGas",
  ]);

  const MAX_RESPONSE_CHARS = 64 * 1024 * 1024;
  const RATE_LIMITED = /rate.?limit|too many requests|throughput|per second/i;
  const RANGE_ERROR = /range|limit|too (?:many|large|big|wide)|more than|exceed|response size|query timeout/i;
  const wait = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

  function createRpc(value, { fetch: fetchFn, timeoutMs = 20000, retries = 3, sleep = wait } = {}) {
    const url = G.parseRpcUrl(value);
    const send = fetchFn ?? ((...args) => root.fetch(...args));
    let nextId = 1;

    async function once(method, params, signal) {
      if (signal?.aborted) throw new RpcError("aborted", "stopped");
      const id = nextId++;
      const controller = new AbortController();
      let timedOut = false;
      const timer = setTimeout(() => {
        timedOut = true;
        controller.abort();
      }, timeoutMs);
      const stop = () => controller.abort();
      signal?.addEventListener("abort", stop, { once: true });
      let status;
      let text;
      try {
        const response = await send(url, {
          method: "POST",
          headers: { "content-type": "application/json" },
          body: JSON.stringify({ jsonrpc: "2.0", id, method, params }),
          credentials: "omit",
          referrerPolicy: "no-referrer",
          redirect: "error",
          cache: "no-store",
          signal: controller.signal,
        });
        status = response.status;
        text = await response.text();
      } catch {
        if (signal?.aborted) throw new RpcError("aborted", "stopped");
        if (timedOut) throw new RpcError("timeout", `${method}: no answer within ${timeoutMs / 1000} seconds`);
        throw new RpcError("network", `${method}: the RPC could not be reached, or it does not allow browser requests`);
      } finally {
        clearTimeout(timer);
        signal?.removeEventListener("abort", stop);
      }
      if (status === 429) throw new RpcError("rate-limit", `${method}: the RPC is limiting requests`, { status });
      if (text.length > MAX_RESPONSE_CHARS) throw new RpcError("shape", `${method}: the answer is too large`);
      let body;
      try {
        body = G.parseJson(text, "RPC response", MAX_RESPONSE_CHARS);
      } catch {
        if (status < 200 || status > 299) throw new RpcError("http", `${method}: HTTP ${status}`, { status });
        throw new RpcError("shape", `${method}: the answer is not JSON`);
      }
      const matches = G.isObject(body) && body.id === id && body.jsonrpc === "2.0";
      const hasResult = matches && Object.hasOwn(body, "result");
      const hasError = matches && Object.hasOwn(body, "error");
      if (hasError && !hasResult && G.isObject(body.error) &&
          Number.isSafeInteger(body.error.code) && typeof body.error.message === "string") {
        // Classify locally. Provider text and data can echo credentials in any form.
        const { code, message, data } = body.error;
        const detail = message.slice(0, 4096);
        if (code === 429 || RATE_LIMITED.test(detail)) {
          throw new RpcError("rate-limit", `${method}: the RPC is limiting requests`, { status });
        }
        const reverted = code === 3 || /revert/i.test(detail);
        const reason = reverted ? G.describeRevert(data) ?? "execution reverted" : undefined;
        const rangeLimited = method === "eth_getLogs" && (code === -32005 || RANGE_ERROR.test(detail));
        const summary = reason ?? (rangeLimited ? "the RPC refused this block range" : "the RPC returned an error");
        throw new RpcError("rpc", `${method}: ${summary}`, { code, reason, rangeLimited, status });
      }
      if (status < 200 || status > 299) throw new RpcError("http", `${method}: HTTP ${status}`, { status });
      if (!hasResult || hasError) {
        throw new RpcError("shape", `${method}: the answer does not belong to this request`);
      }
      return body.result;
    }

    async function call(method, params = [], { signal } = {}) {
      if (!READ_METHODS.has(method)) fail("method-refused", `${method}: this client only reads`);
      for (let attempt = 0; ; attempt++) {
        try {
          return await once(method, params, signal);
        } catch (error) {
          if (!(error instanceof RpcError) || error.kind !== "rate-limit" || attempt >= retries) throw error;
          await sleep(500 * 2 ** attempt);
        }
      }
    }

    return Object.freeze({ url, call });
  }

  const quantity = (n) => "0x" + BigInt(n).toString(16);

  async function readChainId(rpc, expected, options) {
    const chainId = parseSafeQuantity(await rpc.call("eth_chainId", [], options), "eth_chainId");
    if (expected !== undefined) G.requireChain(expected, chainId);
    return chainId;
  }

  async function readBlock(rpc, tag, options) {
    const block = await rpc.call("eth_getBlockByNumber", [tag, false], options);
    if (!G.isObject(block)) throw new RpcError("shape", `block ${tag} was not found`);
    const number = parseSafeQuantity(block.number, "block number");
    if (tag !== "latest" && quantity(number) !== tag) throw new RpcError("shape", `the RPC returned another block than ${tag}`);
    return {
      number,
      hash: parseHex(block.hash, { label: "block hash", bytes: 32 }),
      timestamp: parseSafeQuantity(block.timestamp, "block timestamp"),
    };
  }

  const readCode = async (rpc, address, tag, options) =>
    parseHex(await rpc.call("eth_getCode", [address, tag], options), { label: "code" });

  async function readView(rpc, account, name, bytes, tag, options) {
    const result = await rpc.call("eth_call", [{ to: account, data: G.VIEWS[name] }, tag], options);
    return parseHex(result, { label: name, bytes });
  }

  const readState = async (rpc, account, tag, options) =>
    G.decodeState(await readView(rpc, account, "state()", 32, tag, options));

  const readPqRoot = (rpc, account, tag, options) => readView(rpc, account, "pqRoot()", 32, tag, options);

  function decodeModule(data) {
    const [addressWord, epochWord, codeHash] = [0, 1, 2].map((i) => "0x" + data.slice(2 + 64 * i, 66 + 64 * i));
    if (BigInt(addressWord) >> 160n || BigInt(epochWord) >> 32n) {
      throw new RpcError("shape", "module(): the answer is out of range");
    }
    return { address: "0x" + addressWord.slice(26), epoch: Number(BigInt(epochWord)), codeHash };
  }

  /** Reads one account at one block. Every read uses the same block number. */
  async function probeAccount(rpc, { address, expectedChainId, verifyContracts, signal }) {
    const account = parseAddress(address, "account address");
    const options = { signal };
    const chainId = await readChainId(rpc, expectedChainId, options);
    const block = await readBlock(rpc, "latest", options);
    const tag = quantity(block.number);
    const pinnedDeployment = verifyContracts || !G.chainById(chainId);
    if (pinnedDeployment) await requireDeploymentAt(rpc, chainId, block, options);
    const [codeHex, balance, transactionCount] = await Promise.all([
      readCode(rpc, account, tag, options),
      rpc.call("eth_getBalance", [account, tag], options),
      rpc.call("eth_getTransactionCount", [account, tag], options),
    ]);
    const nonce = parseSafeQuantity(transactionCount, "transaction count");
    const code = G.classifyCode(codeHex, nonce);
    const result = {
      chainId,
      block,
      account,
      balance: parseQuantity(balance, "balance"),
      transactionCount: nonce,
      code,
      anchored: false,
      checks: [],
    };
    if (code.kind !== "glaux") {
      if (pinnedDeployment) await confirmBlock(rpc, block, options);
      return result;
    }

    const [implementationCode, initHash, state, root32, modeWord, moduleData] = await Promise.all([
      pinnedDeployment ? undefined : readCode(rpc, G.IMPLEMENTATION, tag, options),
      readView(rpc, account, "initHash()", 32, tag, options),
      readState(rpc, account, tag, options),
      readPqRoot(rpc, account, tag, options),
      readView(rpc, account, "isPqMode()", 32, tag, options),
      readView(rpc, account, "module()", 96, tag, options),
    ]);
    const pinned = G.CONTRACTS.find((item) => item.role === "I").codeHash;
    const module = decodeModule(moduleData);
    const check = (label, ok, moduleOnly = false) => result.checks.push({ label, ok, moduleOnly });
    check("implementation code matches the v0.6.0 pin", pinnedDeployment || G.keccakHex(implementationCode) === pinned);
    check("initHash() matches the v0.6.0 pin", initHash === G.INIT_HASH);
    check("isPqMode() agrees with state()", BigInt(modeWord) === (state.modePq ? 1n : 0n));
    if (module.address !== G.ZERO_ADDRESS) {
      const moduleCode = await readCode(rpc, module.address, tag, options);
      check("module code matches the hash the account stores", G.keccakHex(moduleCode) === module.codeHash, true);
    }
    if (pinnedDeployment) await confirmBlock(rpc, block, options);
    return { ...result, anchored: state.anchored, state, pqRoot: root32, module };
  }

  /** Compares the six deployed contracts with the pinned v0.6.0 runtime code hashes. */
  async function verifyDeployment(rpc, { expectedChainId, signal } = {}) {
    const options = { signal };
    const chainId = await readChainId(rpc, expectedChainId, options);
    const block = await readBlock(rpc, "latest", options);
    const result = await deploymentAt(rpc, chainId, block, options);
    await confirmBlock(rpc, block, options);
    return result;
  }

  async function confirmBlock(rpc, block, options) {
    const recheck = await readBlock(rpc, quantity(block.number), options);
    if (recheck.hash !== block.hash) throw new RpcError("shape", "the block changed during the reads; try again");
  }

  async function deploymentAt(rpc, chainId, block, options) {
    const tag = quantity(block.number);
    const rows = await Promise.all(
      G.CONTRACTS.map(async (item) => {
        const code = await readCode(rpc, item.address.toLowerCase(), tag, options);
        const found = code === "0x" ? undefined : G.keccakHex(code);
        const status = found === undefined ? "missing" : found === item.codeHash ? "match" : "mismatch";
        return { ...item, status, found, bytes: G.hexLength(code) };
      }),
    );
    return {
      chainId,
      block,
      recorded: G.chainById(chainId) !== undefined,
      rows,
      ok: rows.every((row) => row.status === "match"),
    };
  }

  /** Nothing is known in advance about a chain outside the recorded testnets, so a plan needs all six contracts there. */
  async function requireDeployment(rpc, options) {
    return checkDeployment(await verifyDeployment(rpc, options));
  }

  function checkDeployment(result) {
    const wrong = result.rows.filter((row) => row.status !== "match").map((row) => row.name);
    if (wrong.length) {
      fail(
        "wrong-deployment",
        `${G.chainName(result.chainId)} does not hold the pinned v${G.PROTOCOL_VERSION} code of ${wrong.join(", ")}. The account cannot be recovered there until it does`,
      );
    }
    return result;
  }

  async function requireDeploymentAt(rpc, chainId, block, options) {
    return checkDeployment(await deploymentAt(rpc, chainId, block, options));
  }

  function requireEntryCode(value) {
    const code = parseHex(value, { label: "GlauxEntry code" });
    const pinned = G.CONTRACTS.find((item) => item.role === "Entry").codeHash;
    if (G.keccakHex(code) !== pinned) fail("wrong-entry", "the GlauxEntry code on this chain does not match the v0.6.0 pin");
  }

  /** Dry-runs one planned transaction with eth_call and eth_estimateGas against the latest state. */
  async function simulate(rpc, step, { from, verifyContracts, signal } = {}) {
    const options = { signal };
    const chainId = await readChainId(rpc, step.chainId, options);
    const block = verifyContracts || !G.chainById(chainId) ? await readBlock(rpc, "latest", options) : undefined;
    const tag = block ? quantity(block.number) : "latest";
    // Calling an address without code can succeed without executing the recovery.
    if (block) await requireDeploymentAt(rpc, chainId, block, options);
    else requireEntryCode(await readCode(rpc, G.ENTRY, tag, options));
    const request = { to: G.ENTRY, data: step.data, value: "0x0" };
    if (from) request.from = parseAddress(from, "sender");
    try {
      await rpc.call("eth_call", [request, tag], options);
      const gasParams = block ? [request, tag] : [request];
      const gas = parseQuantity(await rpc.call("eth_estimateGas", gasParams, options), "gas estimate");
      if (block) await confirmBlock(rpc, block, options);
      return { ok: true, gas };
    } catch (error) {
      if (!(error instanceof RpcError) || !error.reason) throw error;
      if (block) await confirmBlock(rpc, block, options);
      return { ok: false, reason: error.reason };
    }
  }

  Object.assign(G, {
    RpcError,
    READ_METHODS,
    createRpc,
    quantity,
    readChainId,
    readBlock,
    confirmBlock,
    readState,
    readPqRoot,
    probeAccount,
    verifyDeployment,
    requireDeployment,
    requireDeploymentAt,
    requireEntryCode,
    simulate,
  });
})(globalThis);
