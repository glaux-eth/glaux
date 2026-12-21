// SPDX-License-Identifier: MIT
// Turns signed, public recovery data into GlauxEntry transactions. Nothing here signs, and nothing here asks for a
// key: every signature is already inside the data that comes in.
(function (root) {
  "use strict";
  const G = (root.GlauxRecovery = root.GlauxRecovery || {});
  const { fail, checkKeys, parseHex, parseAddress } = G;

  const DESCRIPTOR_SCHEMA = "glaux.recovery-descriptor.v1";
  const BUNDLE_SCHEMA = "glaux.recovery-web.bundle.v1";

  // The deployment block of a v1 recovery descriptor, for this release.
  const address = (role) => G.CONTRACTS.find((item) => item.role === role).address.toLowerCase();
  const DEPLOYMENT = Object.freeze({
    deployer: G.NICK,
    implementation: address("I"),
    entry: address("Entry"),
    p256_soft: address("F"),
    slh_verifier: address("V"),
    checks: address("C"),
    cold: address("R"),
    init_hash: G.INIT_HASH,
  });

  // GlauxEntry initialises from the birth segment itself, and only the ERC-4337 EntryPoint may call the second one.
  const NOT_THROUGH_ENTRY = new Set(["glaux.initialize", "glaux.execute4337WithCallGas"]);

  const readArray = (value, label, max = 65535) => {
    if (!Array.isArray(value)) fail("bad-json", `${label}: expected a list`);
    if (value.length > max) fail("too-long", `${label}: more than ${max} items`);
    return value;
  };

  /** Decodes the blocks and checks that each one starts from the configuration the previous one left. */
  function linkBlocks(commitment, blockHexes) {
    let current = commitment;
    return blockHexes.map((hex, i) => {
      let block;
      try {
        block = G.decodeBlock(hex);
      } catch (error) {
        if (error instanceof G.InputError) fail(error.code, `update ${i + 1}: ${error.message}`);
        throw error;
      }
      if (block.before !== current) {
        fail("broken-history", `update ${i + 1} (${block.opName}): does not follow from the previous configuration`);
      }
      current = block.after.commitment;
      return { ...block, updateNonce: i + 1 };
    });
  }

  function makePackage({ source, commitment, birthHex, blockHexes = [], accountCalldata }) {
    const birth = birthHex === undefined ? undefined : G.decodeBirth(birthHex);
    if (!birth && commitment === undefined) fail("missing-field", 'without "birth", the account "commitment" is needed');
    const c = commitment === undefined ? birth.commitment : parseHex(commitment, { label: "commitment", bytes: 32 });
    if (birth && birth.commitment !== c) fail("commitment-mismatch", "the birth segment has a different commitment");
    if (birth?.form === "native-pq" && blockHexes.length) {
      fail("broken-history", "a post-quantum birth cannot be followed by classical update blocks");
    }
    const raw = accountCalldata === undefined ? undefined : G.decodeAccountCalldata(accountCalldata);
    if (raw && NOT_THROUGH_ENTRY.has(raw.path)) {
      fail("wrong-selector", `account calldata: ${raw.path} cannot be delivered this way`);
    }
    return {
      source,
      commitment: c,
      account: G.create2Address(c),
      birth,
      blocks: linkBlocks(c, blockHexes),
      accountCalldata: raw,
    };
  }

  function readDescriptor(source) {
    checkKeys(
      source,
      "descriptor",
      ["schema", "protocol_version", "account", "deployment", "birth", "updates", "snapshots"],
      ["pq_changes", "migra"],
    );
    if (source.protocol_version !== G.PROTOCOL_VERSION) {
      fail("wrong-version", `descriptor: made for another protocol version; this app handles ${G.PROTOCOL_VERSION} only`);
    }
    checkKeys(source.deployment, "deployment", Object.keys(DEPLOYMENT));
    for (const [key, expected] of Object.entries(DEPLOYMENT)) {
      if (source.deployment[key] !== expected) {
        fail("wrong-deployment", `deployment.${key}: not the v${G.PROTOCOL_VERSION} testnet deployment`);
      }
    }
    if (source.migra !== undefined || (source.pq_changes !== undefined && readArray(source.pq_changes, "pq_changes").length)) {
      fail(
        "unsupported-history",
        "descriptor: contains PQ certificates or a migration. Use the SDK or scripts/recovery to plan this account",
      );
    }
    checkKeys(source.birth, "birth", ["commitment", "segment_bytes", "anchor"]);
    readArray(source.snapshots, "snapshots");
    const blockHexes = readArray(source.updates, "updates").map((update, i) => {
      const label = `updates[${i}]`;
      checkKeys(update, label, ["update_nonce", "op", "block_bytes", "published_on"]);
      if (update.update_nonce !== i + 1) fail("broken-history", `${label}: expected update_nonce ${i + 1}`);
      return update.block_bytes;
    });
    const result = makePackage({
      source: "recovery descriptor",
      commitment: source.birth.commitment,
      birthHex: source.birth.segment_bytes,
      blockHexes,
    });
    result.blocks.forEach((block, i) => {
      if (source.updates[i].op !== block.opName) {
        fail("broken-history", `updates[${i}]: "op" says ${String(source.updates[i].op).slice(0, 32)}, the block is ${block.opName}`);
      }
    });
    if (parseAddress(source.account, "account") !== result.account) {
      fail("commitment-mismatch", "descriptor: the birth segment belongs to a different account address");
    }
    return result;
  }

  /**
   * Reads pasted recovery data. Accepted: a v1 recovery descriptor, a bundle exported by this app, a small JSON
   * object {birth, commitment, blocks, account_calldata}, or a bare 0x birth segment.
   */
  function parsePackage(text) {
    if (typeof text === "string" && /^\s*0x/.test(text)) {
      return makePackage({ source: "birth segment", birthHex: text.trim() });
    }
    const source = G.parseJsonObject(text, "recovery data");
    if (source.schema === DESCRIPTOR_SCHEMA) return readDescriptor(source);
    if (source.schema === BUNDLE_SCHEMA) {
      if (!G.isObject(source.descriptor)) {
        fail("incomplete-history", "bundle: the scan could not rebuild the full signed history, so there is no descriptor");
      }
      return { ...readDescriptor(source.descriptor), source: "exported bundle" };
    }
    if (source.schema !== undefined) fail("unknown-schema", "recovery data: unknown schema");
    checkKeys(source, "recovery data", [], ["birth", "commitment", "blocks", "account_calldata"]);
    const blockHexes = source.blocks === undefined ? [] : readArray(source.blocks, "blocks");
    if (source.account_calldata !== undefined && blockHexes.length) {
      fail("ambiguous", 'recovery data: use either "blocks" or "account_calldata", not both');
    }
    return makePackage({
      source: "signed blocks",
      commitment: source.commitment,
      birthHex: source.birth,
      blockHexes,
      accountCalldata: source.account_calldata,
    });
  }

  /** Signed glaux.spend calldata, as an extra input next to the recovery data. */
  function parseSpend(value) {
    const decoded = G.decodeAccountCalldata(value);
    if (decoded.path !== "glaux.spend") fail("wrong-selector", `spend: expected glaux.spend calldata, found ${decoded.path}`);
    return decoded.spend;
  }

  function requireChain(expected, actual, who = "RPC") {
    if (expected !== actual) {
      fail("chain-mismatch", `${who} is on ${G.chainName(actual)} (${actual}), not ${G.chainName(expected)} (${expected})`);
    }
  }

  /** Where the account on the target chain stands in this history. An account without a birth is not anchored. */
  function locate(pack, target) {
    if (!target.anchored) {
      if (!pack.birth) fail("missing-birth", "the account does not exist on this chain yet, so the birth segment is needed");
      return { applied: 0, commitment: pack.commitment };
    }
    const { state } = target;
    if (state.upgraded) fail("wrong-state", "the account has been upgraded; v0.6.0 calldata no longer applies");
    const raw = pack.accountCalldata;
    if (state.modePq) {
      if (pack.blocks.length || target.wantsSpend || raw?.blocks.length || raw?.spend) {
        fail("wrong-state", "the account is in post-quantum mode; classical updates and spends are closed");
      }
      return { applied: 0, commitment: undefined };
    }
    if (raw) return { applied: 0, commitment: undefined };
    if (state.updateNonce > pack.blocks.length) {
      fail(
        "history-behind",
        `the chain is at update ${state.updateNonce}, but this data ends at update ${pack.blocks.length}. Scan for newer updates first`,
      );
    }
    const commitment = state.updateNonce === 0 ? pack.commitment : pack.blocks[state.updateNonce - 1].after.commitment;
    // PQ certificates change the commitment without a new update nonce, so a mismatch can be legitimate history.
    if (!G.commitmentMatches(commitment, state)) {
      fail("state-mismatch", `the account on this chain has a different configuration at update ${state.updateNonce}`);
    }
    return { applied: state.updateNonce, commitment };
  }

  function checkRawCalldata(raw, commitment, state) {
    let current = commitment;
    const matches = (value) => current !== undefined ? value === current : G.commitmentMatches(value, state);
    for (const block of raw.blocks) {
      if (!matches(block.before)) fail("state-mismatch", "account calldata: the update does not match the current configuration");
      current = block.after.commitment;
    }
    if (raw.spend && !matches(raw.spend.opening.commitment)) {
      fail("state-mismatch", "account calldata: the spend does not match the current configuration");
    }
  }

  /**
   * Plans the GlauxEntry transactions for one chain.
   * @param pack   result of parsePackage
   * @param target { chainId, anchored, state } with `state` from decodeState when the account is anchored
   * @param spend  optional result of parseSpend; it must be signed for this chain and for the final configuration
   */
  function planTransactions(pack, target, { spend, now } = {}) {
    if (!G.chainById(target.chainId)) {
      fail("wrong-chain", `chain ${target.chainId} is not one of the recorded v${G.PROTOCOL_VERSION} testnets`);
    }
    if (spend && pack.accountCalldata) fail("ambiguous", "use either a signed spend or account calldata, not both");
    const { applied, commitment } = locate(pack, { ...target, wantsSpend: spend !== undefined });
    const pending = pack.accountCalldata ? [] : pack.blocks.slice(applied);
    const steps = [];
    const warnings = [];
    const add = (label, accountCalldata, details = {}) => {
      const birth = !target.anchored && steps.length === 0 ? pack.birth.hex : "0x";
      steps.push({
        label: birth === "0x" ? label : `Deploy the account, then ${label}`,
        chainId: target.chainId,
        to: G.ENTRY,
        value: "0x0",
        data: G.encodeEntryCalldata(pack.commitment, birth, accountCalldata),
        updates: [],
        ...details,
      });
    };
    const addConfig = (block) =>
      add(`apply update ${block.updateNonce} (${block.opName})`, G.concatHex(G.SELECTORS["glaux.config"], block.hex), {
        updates: [block.updateNonce],
      });

    if (pack.accountCalldata) {
      const raw = pack.accountCalldata;
      checkRawCalldata(raw, commitment, target.state);
      add(`run ${raw.path}`, raw.hex, { spend: raw.spend });
      if (raw.opaque) warnings.push(`${raw.path} is passed through as it is. This app did not decode it.`);
      noteSpend(raw.spend, now, warnings);
    } else if (spend) {
      const last = pack.blocks.length ? pack.blocks[pack.blocks.length - 1].after.commitment : pack.commitment;
      if (spend.opening.commitment !== last) {
        fail("state-mismatch", "the spend is signed for a different configuration than the last update leaves");
      }
      // SET_MODULE is only valid on its own, and one updateAndSpend holds at most 255 updates.
      let split = pending.length;
      while (split > 0 && pending[split - 1].op !== G.OP.SET_MODULE && pending.length - split < 255) split--;
      pending.slice(0, split).forEach(addConfig);
      const joined = pending.slice(split);
      if (joined.length) {
        const calldata = G.concatHex(
          G.SELECTORS["glaux.updateAndSpend"],
          G.uintHex(joined.length, 1),
          ...joined.map((block) => block.hex),
          "0x" + spend.hex.slice(10),
        );
        const updates = joined.map((block) => block.updateNonce);
        add(`apply update ${updates.join(", ")} and run the spend`, calldata, { updates, spend });
      } else {
        add("run the spend", spend.hex, { spend });
      }
      noteSpend(spend, now, warnings);
    } else if (pending.length) {
      pending.forEach(addConfig);
    } else if (!target.anchored) {
      add("stop there", "0x");
      steps[0].label = "Deploy and initialise the account";
    }
    if (steps.length > 1) warnings.push("Send the transactions in order and wait for each one to be mined.");
    return { chainId: target.chainId, account: pack.account, steps, warnings, applied, pending: pending.length };
  }

  function noteSpend(spend, now, warnings) {
    if (!spend) return;
    warnings.push("A spend is signed for one chain and one nonce. Calldata does not show which, so simulate it first.");
    if (now !== undefined && spend.validUntil < now) warnings.push("The spend has expired and will revert.");
  }

  // ---------------------------------------------------------------- output

  // Linux refuses a single command argument of 128 KiB or more.
  const MAX_ARGUMENT_CHARS = 131071;

  /**
   * A cast command for one planned transaction. Only checked lowercase hex and a checked integer are written into
   * it. The account name and the RPC URL stay shell variables, so neither is ever pasted into the command.
   */
  function formatCastSend({ chainId, data }) {
    const chain = G.parseDecimal(chainId, "chain ID", { min: 1 });
    const calldata = parseHex(data, { label: "calldata", minBytes: 1 });
    return [
      `cast send ${G.checksumAddress(G.ENTRY)}`,
      `--data ${calldata}`,
      `--chain ${chain}`,
      '--account "$PAYER"',
      '--rpc-url "$RPC_URL"',
    ].join(" \\\n  ");
  }

  const castFitsLinux = (data) => data.length <= MAX_ARGUMENT_CHARS;

  /** Parameters for eth_sendTransaction. The wallet chooses gas and nonce and asks the person to confirm. */
  function walletTransaction(step, from) {
    return {
      from: parseAddress(from, "wallet account"),
      to: G.ENTRY,
      value: "0x0",
      data: parseHex(step.data, { label: "calldata", minBytes: 1 }),
      chainId: "0x" + G.parseDecimal(step.chainId, "chain ID", { min: 1 }).toString(16),
    };
  }

  /** Names a glaux revert. Unknown data is returned as it is. */
  function describeRevert(data) {
    if (typeof data !== "string" || !/^0x[0-9a-fA-F]{8,}$/.test(data)) return undefined;
    const name = G.errorName(data.slice(0, 10).toLowerCase());
    return name && data.length === 10 ? name : data.slice(0, 202);
  }

  Object.assign(G, {
    DESCRIPTOR_SCHEMA,
    BUNDLE_SCHEMA,
    DEPLOYMENT,
    parsePackage,
    parseSpend,
    requireChain,
    planTransactions,
    formatCastSend,
    castFitsLinux,
    walletTransaction,
    describeRevert,
  });
})(globalThis);
