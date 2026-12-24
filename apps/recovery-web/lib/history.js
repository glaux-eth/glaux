// SPDX-License-Identifier: MIT
// Finds the public history of an account: event logs first, then the signed bytes in the transactions behind them.
//
// Logs only say where to look. A module installed in an account can write logs under the account's address, so the
// history counts as complete only when the signed calldata replays to the configuration the account stores.
(function (root) {
  "use strict";
  const G = (root.GlauxRecovery = root.GlauxRecovery || {});
  const { fail, parseHex, parseSafeQuantity, RpcError } = G;

  const badLog = (message) => {
    throw new RpcError("shape", `eth_getLogs: ${message}`);
  };

  // ---------------------------------------------------------------- event decoding

  /** Decodes the data of one of the known events. Every word must be in the range of its type. */
  function decodeEvent(topic, data) {
    const event = G.EVENTS.find((item) => item.topic === topic);
    if (!event) badLog(`unknown topic ${String(topic).slice(0, 66)}`);
    const hex = parseHex(data, { label: `${event.name} data`, bytes: 32 * event.words });
    const word = (i) => "0x" + hex.slice(2 + 64 * i, 66 + 64 * i);
    const words = (i, count) => Array.from({ length: count }, (_, j) => word(i + j));
    const uint = (i, bits) => {
      const value = BigInt(word(i));
      if (value >> BigInt(bits)) badLog(`${event.name}: word ${i} is out of range`);
      return Number(value);
    };
    const address = (i) => {
      if (BigInt(word(i)) >> 160n) badLog(`${event.name}: word ${i} is not an address`);
      return "0x" + word(i).slice(26);
    };
    const decode = {
      Configured: () => ({
        n: uint(0, 8),
        slotHashes: words(1, 4),
        pqEpoch: uint(5, 32),
        keyIds: words(6, 4),
        salt: word(10),
      }),
      KeyChanged: () => ({
        updateNonce: uint(0, 16),
        op: uint(1, 8),
        index: uint(2, 8),
        subject: word(3),
        newSalt: word(4),
      }),
      PqChanged: () => ({ pqEpoch: uint(0, 32), keyIds: words(1, 4) }),
      Migrated: () => ({ module: address(0), codeHash: word(1), initPolicyHash: word(2) }),
      ModuleChanged: () => ({ epoch: uint(0, 32), module: address(1), codeHash: word(2), initPolicyHash: word(3) }),
      Upgraded: () => ({ epoch: uint(0, 32), implementation: address(1), codeHash: word(2) }),
    };
    return { name: event.name, fields: decode[event.name]() };
  }

  function readLog(raw, { account, from, to }) {
    if (!G.isObject(raw)) badLog("a log is not an object");
    if (raw.removed === true) badLog("a log was removed by a chain reorganisation; scan again");
    if (parseHex(raw.address, { label: "log address", bytes: 20 }) !== account) badLog("a log belongs to another address");
    if (!Array.isArray(raw.topics) || raw.topics.length !== 1) badLog("a log has an unexpected number of topics");
    const topic = parseHex(raw.topics[0], { label: "log topic", bytes: 32 });
    const blockNumber = parseSafeQuantity(raw.blockNumber, "log block number");
    if (blockNumber < from || blockNumber > to) badLog("a log is outside the requested blocks");
    return {
      ...decodeEvent(topic, raw.data),
      blockNumber,
      blockHash: parseHex(raw.blockHash, { label: "log block hash", bytes: 32 }),
      logIndex: parseSafeQuantity(raw.logIndex, "log index"),
      txHash: parseHex(raw.transactionHash, { label: "log transaction hash", bytes: 32 }),
      data: raw.data.toLowerCase(),
    };
  }

  // ---------------------------------------------------------------- scanner

  const canShrink = (error) =>
    error instanceof RpcError &&
    (error.rangeLimited ||
      (error.kind === "http" && error.status === 413) ||
      error.kind === "timeout");

  /**
   * Reads the account's events from `fromBlock` to `toBlock`, one bounded request at a time. When the RPC says a
   * range is too large, the range is halved and the scan continues with the smaller size. Nothing is skipped:
   * any other failure stops the scan.
   */
  async function scanLogs(rpc, {
    address, fromBlock, toBlock, chunkSize = 10000, maxRequests = 5000, expectedChainId, verifyContracts, signal, onProgress,
  }) {
    const account = G.parseAddress(address, "account address");
    const from = G.parseDecimal(fromBlock, "from block");
    const size0 = G.parseDecimal(chunkSize, "blocks per request", { min: 1, max: 1000000 });
    const options = { signal };
    const chainId = await G.readChainId(rpc, expectedChainId, options);
    const latest = await G.readBlock(rpc, "latest", options);
    const to = toBlock === undefined || toBlock === "" ? latest.number : G.parseDecimal(toBlock, "to block");
    if (to > latest.number) fail("bad-range", `to block: the chain has only reached block ${latest.number}`);
    if (from > to) fail("bad-range", "from block: must not be after the last block");
    const head = to === latest.number ? latest : await G.readBlock(rpc, G.quantity(to), options);
    if (verifyContracts || !G.chainById(chainId)) await G.requireDeploymentAt(rpc, chainId, head, options);

    const topics = [G.EVENTS.map((event) => event.topic)];
    const seen = new Map();
    const blockHashes = new Map();
    let start = from;
    let size = size0;
    let requests = 0;
    while (start <= to) {
      if (++requests > maxRequests) {
        fail("too-many-requests", `the scan needs more than ${maxRequests} requests; use a narrower block range or another RPC`);
      }
      const end = Math.min(start + size - 1, to);
      let raw;
      try {
        const filter = { address: account, fromBlock: G.quantity(start), toBlock: G.quantity(end), topics };
        raw = await rpc.call("eth_getLogs", [filter], options);
      } catch (error) {
        if (!canShrink(error) || end === start) throw error;
        size = Math.max(1, Math.floor((end - start + 1) / 2));
        continue;
      }
      if (!Array.isArray(raw)) badLog("the answer is not a list");
      for (const item of raw) {
        const log = readLog(item, { account, from: start, to: end });
        const key = `${log.blockNumber}:${log.logIndex}`;
        const known = seen.get(key);
        if (known && JSON.stringify(known) !== JSON.stringify(log)) badLog("two different logs at the same position");
        if ((blockHashes.get(log.blockNumber) ?? log.blockHash) !== log.blockHash) badLog("two hashes for one block");
        blockHashes.set(log.blockNumber, log.blockHash);
        seen.set(key, log);
      }
      onProgress?.({ from, to, done: end, events: seen.size, requests, size });
      start = end + 1;
    }
    await G.confirmBlock(rpc, head, options);
    const events = [...seen.values()].sort((a, b) => a.blockNumber - b.blockNumber || a.logIndex - b.logIndex);
    return { account, chainId, from, to, toHash: head.hash, events, requests };
  }

  // ---------------------------------------------------------------- signed bytes behind the events

  /** The birth and update blocks inside one transaction sent straight to GlauxEntry or to the account. */
  function extractFromTransaction(account, to, input) {
    const read = (calldata) => (calldata === "0x" ? [] : G.decodeAccountCalldata(calldata).blocks);
    if (to === G.ENTRY) {
      const entry = G.decodeEntryCalldata(input);
      if (G.create2Address(entry.commitment) !== account) fail("other-account", "the transaction is for another account");
      return { birth: entry.birth, blocks: read(entry.accountCalldata) };
    }
    if (to === account) {
      if (input.startsWith(G.SELECTORS["glaux.initialize"])) {
        return { birth: G.decodeBirth("0x" + input.slice(10)), blocks: [] };
      }
      return { blocks: read(input) };
    }
    return fail("indirect", "the transaction went through another contract, which this app does not unpack");
  }

  const birthMatches = (birth, fields) =>
    birth.n === fields.n &&
    birth.pqEpoch === fields.pqEpoch &&
    birth.salt === fields.salt &&
    birth.keyIds.every((id, i) => id === fields.keyIds[i]) &&
    fields.slotHashes.every((hash, i) => hash === (birth.slotHashes[i] ?? G.ZERO32));

  const blockMatches = (block, fields) =>
    block.op === fields.op &&
    block.index === fields.index &&
    block.subject === fields.subject &&
    block.newSalt === fields.newSalt;

  /**
   * Matches events with the signed bytes of their transactions and replays them.
   * @param transactions Map from transaction hash to { to, input }
   * @param state        decoded state() and pqRoot at the last scanned block, when they could be read
   */
  function rebuildHistory({ chainId, account, events, transactions, state }) {
    const notes = [];
    const extracted = new Map();
    for (const [hash, tx] of transactions) {
      try {
        extracted.set(hash, extractFromTransaction(account, tx.to, tx.input));
      } catch (error) {
        if (!(error instanceof G.InputError)) throw error;
        notes.push(`Transaction ${hash}: ${error.message}.`);
      }
    }
    const anchorOf = (event) => ({ chain_id: chainId, block_number: event.blockNumber, tx_hash: event.txHash });
    const named = (name) => events.filter((event) => event.name === name);

    // The birth emits the first Configured. Later publishConfig calls can repeat it.
    const configured = named("Configured")[0];
    let birth = null;
    if (configured) {
      const candidate = extracted.get(configured.txHash)?.birth;
      if (candidate && candidate.account === account && birthMatches(candidate, configured.fields)) {
        birth = { commitment: candidate.commitment, segment_bytes: candidate.hex, anchor: anchorOf(configured) };
      }
    }
    if (!birth) notes.push("The birth segment was not found in these blocks. Start from an earlier block.");

    const updates = [];
    const used = new Set();
    named("KeyChanged").forEach((event) => {
      const block = extracted
        .get(event.txHash)
        ?.blocks.find((item) => !used.has(item) && blockMatches(item, event.fields));
      if (!block) {
        notes.push(`Update ${event.fields.updateNonce}: the signed block was not found in its transaction.`);
        return;
      }
      used.add(block);
      updates.push({
        update_nonce: event.fields.updateNonce,
        op: block.opName,
        block_bytes: block.hex,
        published_on: [anchorOf(event)],
      });
    });
    if (updates.some((update, i) => update.update_nonce !== i + 1)) {
      notes.push("The updates found do not run from 1 without a gap.");
    }

    // A reserve update writes PqChanged and KeyChanged together. Any other PqChanged comes from a PQ certificate.
    const native = configured?.fields.n === 0;
    const reserveUpdates = named("KeyChanged").filter((event) => event.fields.op === G.OP.INIT_RESERVE).length;
    if (named("PqChanged").length > reserveUpdates) {
      notes.push("The history contains PQ certificates. Use the SDK or scripts/recovery for this account.");
    }
    if (named("Migrated").length > (native ? 1 : 0) || (native && named("ModuleChanged").length)) {
      notes.push("The history contains post-quantum mode changes. Use the SDK or scripts/recovery for this account.");
    }
    if (state?.upgraded || named("Upgraded").length) {
      notes.push("The account was upgraded. This app only follows v0.6.0 accounts.");
    }

    if (!state) {
      notes.push("state() could not be read at the last scanned block, so the history is not confirmed.");
    } else if (!state.anchored) {
      notes.push("The account was not initialised at the last scanned block.");
    } else if (state.updateNonce !== updates.length) {
      notes.push(`The account is at update ${state.updateNonce}, but ${updates.length} signed updates were found.`);
    }

    let descriptor = null;
    if (birth && notes.length === 0) {
      const candidate = {
        schema: G.DESCRIPTOR_SCHEMA,
        protocol_version: G.PROTOCOL_VERSION,
        account,
        deployment: { ...G.DEPLOYMENT },
        birth,
        updates,
        snapshots: [],
      };
      try {
        const pack = G.parsePackage(JSON.stringify(candidate));
        const last = pack.blocks.at(-1)?.after ?? pack.birth;
        // A migration freezes the classical commitment. The mode and PQ root must agree independently.
        if (state.modePq !== native || last.pqRoot !== state.pqRoot || (!native && !G.commitmentMatches(last.commitment, state))) {
          fail("state-mismatch", "the replay ends in another configuration");
        }
        descriptor = candidate;
      } catch (error) {
        if (!(error instanceof G.InputError)) throw error;
        notes.push(`The signed history does not replay: ${error.message}.`);
      }
    }
    return { birth, updates, notes, descriptor, complete: descriptor !== null };
  }

  async function readTransaction(rpc, event, options) {
    const tx = await rpc.call("eth_getTransactionByHash", [event.txHash], options);
    if (!G.isObject(tx) || tx.hash?.toLowerCase?.() !== event.txHash) {
      throw new RpcError("shape", `transaction ${event.txHash} was not returned by the RPC`);
    }
    const to = tx.to === null ? null : parseHex(tx.to, { label: "transaction target", bytes: 20 });
    return { to, input: parseHex(tx.input, { label: "transaction input", maxBytes: Infinity }) };
  }

  /** Scans, fetches the transactions, rebuilds the history and returns the exportable bundle. */
  async function scanHistory(rpc, { signal, ...range }) {
    const options = { signal };
    const scan = await scanLogs(rpc, { ...range, signal });
    const { chainId } = scan;
    const transactions = new Map();
    for (const event of scan.events) {
      if (transactions.has(event.txHash) || !["Configured", "KeyChanged"].includes(event.name)) continue;
      transactions.set(event.txHash, await readTransaction(rpc, event, options));
    }
    let state;
    let observed;
    try {
      const tag = G.quantity(scan.to);
      if (range.verifyContracts || !G.chainById(chainId)) {
        const code = await rpc.call("eth_getCode", [scan.account, tag], options);
        if (G.classifyCode(code).kind !== "glaux") fail("wrong-state", "the address is not a v0.6.0 clone at the last block");
      }
      state = await G.readState(rpc, scan.account, tag, options);
      if (state.anchored) {
        observed = {
          observed_update_nonce: state.updateNonce,
          observed_state: { mode_pq: state.modePq, upgraded: state.upgraded },
        };
      }
      state.pqRoot = await G.readPqRoot(rpc, scan.account, tag, options);
      if (observed) observed.observed_state.pq_root = state.pqRoot;
    } catch (error) {
      state = undefined;
      // An account without code answers with nothing, and a node without old state refuses. Both leave a note.
      if (error.kind === "aborted" || !(error instanceof RpcError || error instanceof G.InputError)) throw error;
    }
    if (range.verifyContracts || !G.chainById(chainId)) {
      await G.confirmBlock(rpc, { number: scan.to, hash: scan.toHash }, options);
    }
    const history = rebuildHistory({ chainId, account: scan.account, events: scan.events, transactions, state });
    return {
      schema: G.BUNDLE_SCHEMA,
      protocol_version: G.PROTOCOL_VERSION,
      chain_id: chainId,
      rpc: G.redactRpcUrl(rpc.url),
      account: scan.account,
      from_block: scan.from,
      to_block: scan.to,
      to_block_hash: scan.toHash,
      ...observed,
      complete: history.complete,
      notes: history.notes,
      events: scan.events.map((event) => ({
        name: event.name,
        block_number: event.blockNumber,
        block_hash: event.blockHash,
        log_index: event.logIndex,
        tx_hash: event.txHash,
        data: event.data,
        fields: event.fields,
      })),
      birth: history.birth,
      updates: history.updates,
      descriptor: history.descriptor,
    };
  }

  Object.assign(G, { decodeEvent, scanLogs, extractFromTransaction, rebuildHistory, scanHistory });
})(globalThis);
