// SPDX-License-Identifier: MIT
// The page. All text from outside goes in as text nodes; nothing is ever parsed as HTML.
(function (root) {
  "use strict";
  const G = (root.GlauxRecovery = root.GlauxRecovery || {});

  /** Wei as a decimal amount of ether, without rounding. */
  function formatEther(wei) {
    const digits = BigInt(wei).toString().padStart(19, "0");
    const fraction = digits.slice(-18).replace(/0+$/, "");
    return digits.slice(0, -18) + (fraction ? "." + fraction : "");
  }

  const DURATION_UNITS = [["day", 86400], ["hour", 3600], ["minute", 60], ["second", 1]];

  /** A number of seconds in its two largest units, rounded down: "1 hour 2 minutes". */
  function formatDuration(seconds) {
    const total = Math.floor(seconds);
    const first = DURATION_UNITS.findIndex(([, size]) => total >= size);
    if (first < 0) return "0 seconds";
    const rest = total % DURATION_UNITS[first][1];
    return DURATION_UNITS.slice(first, first + 2)
      .map(([unit, size], i) => [Math.floor((i ? rest : total) / size), unit])
      .filter(([count]) => count > 0)
      .map(([count, unit]) => `${count} ${unit}${count === 1 ? "" : "s"}`)
      .join(" ");
  }

  /** One plain sentence for each result of classifyCode. */
  function describeCode(code) {
    const at = code.implementation ? G.checksumAddress(code.implementation) : "";
    switch (code.kind) {
      case "glaux":
        return "A glaux v0.6.0 account clone.";
      case "other-implementation":
        return code.release
          ? `A glaux clone of ${code.release} (${at}). This app only reads v0.6.0 accounts.`
          : `A clone with the glaux layout, but of an unknown implementation (${at}). Do not trust it as a glaux account.`;
      case "eip1167":
        return `A standard EIP-1167 proxy to ${at}, not a glaux account.`;
      case "delegated":
        return `An ordinary key-controlled address with an EIP-7702 delegation to ${at}, not a glaux account.`;
      case "eoa":
        return "An ordinary key-controlled address: no code, and it has sent transactions.";
      case "empty":
        return "No code. The account is not deployed on this chain, or the address is unused.";
      default:
        return `Another contract (${code.bytes} bytes), not a glaux account.`;
    }
  }

  function startUi(document) {
    const window = document.defaultView;
    const $ = (id) => document.getElementById(id);

    function el(tag, props = {}, ...children) {
      const node = document.createElement(tag);
      for (const [key, value] of Object.entries(props)) {
        if (key === "class") node.className = value;
        else if (key in node) node[key] = value;
        else node.setAttribute(key, value);
      }
      node.append(...children.filter((child) => child !== undefined && child !== null));
      return node;
    }

    const mono = (text) => el("code", {}, String(text));
    const badge = (tone, text) => el("span", { class: `badge ${tone}` }, text);
    const note = (tone, ...children) => el("p", { class: `note ${tone}`, role: tone === "bad" ? "alert" : "note" }, ...children);
    const list = (items) => el("ul", { class: "notes" }, ...items.map((item) => el("li", {}, item)));
    const pairs = (rows) =>
      el("dl", { class: "pairs" }, ...rows.flatMap(([term, value]) => [el("dt", {}, term), el("dd", {}, value)]));

    function errorText(error) {
      if (error instanceof G.InputError || error instanceof G.RpcError) return error.message;
      if (error?.code === 4001) return "The request was declined in the wallet.";
      return "The request could not be completed.";
    }

    // -------------------------------------------------------------- tasks: one at a time per panel

    const tasks = new Map();

    async function run(name, button, output, work) {
      tasks.get(name)?.abort();
      const controller = new AbortController();
      const current = () => tasks.get(name) === controller;
      const show = (...nodes) => current() && output.replaceChildren(...nodes);
      tasks.set(name, controller);
      button.disabled = true;
      output.setAttribute("aria-busy", "true");
      show(el("p", { class: "muted" }, "Working…"));
      try {
        show(...(await work(controller.signal, show)));
      } catch (error) {
        show(note("bad", errorText(error)));
      } finally {
        if (current()) {
          tasks.delete(name);
          button.disabled = false;
          output.removeAttribute("aria-busy");
        }
      }
    }

    function reset(name, button, output) {
      tasks.get(name)?.abort();
      tasks.delete(name);
      button.disabled = false;
      output.removeAttribute("aria-busy");
      output.replaceChildren();
    }

    function copyButton(source, label = "Copy") {
      const button = el("button", { type: "button", class: "quiet" }, label);
      button.addEventListener("click", async () => {
        try {
          await window.navigator.clipboard.writeText(source.value);
        } catch {
          source.focus();
          source.select();
          document.execCommand("copy");
        }
        button.textContent = "Copied";
        window.setTimeout(() => (button.textContent = label), 1500);
      });
      return button;
    }

    const readOnly = (value, label, rows) =>
      el("textarea", { class: "code", readOnly: true, rows, value, spellcheck: false, "aria-label": label });

    // -------------------------------------------------------------- connection

    const chainSelect = $("chain");
    for (const chain of G.CHAINS) chainSelect.append(el("option", { value: chain.key }, `${chain.name} (${chain.id})`));
    chainSelect.append(el("option", { value: "custom" }, "Another EVM chain, by chain ID and RPC URL"));

    const presetChain = () => G.CHAINS.find((chain) => chain.key === chainSelect.value);
    const chosenChainId = () => G.resolveChainId(chainSelect.value, $("chain-id").value.trim());
    const connection = () => ({
      expectedChainId: chosenChainId(),
      verifyContracts: !presetChain(),
      rpc: G.createRpc($("rpc-url").value.trim()),
    });
    const amount = (wei, chainId) => `${formatEther(wei)} ${G.chainById(chainId) ? "ETH" : "of the native coin"}`;

    // A result never outlives the inputs it was made from.
    function connectionChanged() {
      verifiedDeployments.clear();
      reset("verify", $("verify"), $("verify-output"));
      accountChanged();
    }
    function accountChanged() {
      reset("probe", $("probe"), $("probe-output"));
      stopScan();
      planChanged();
      signChanged();
      liveChanged();
    }
    const liveChanged = () => reset("capsule-live", $("capsule-check"), $("capsule-live-output"));
    /** Chains outside the recorded testnets on which panel 4 matched all six contracts. */
    const verifiedDeployments = new Set();
    const canSend = (chainId) => G.chainById(chainId) !== undefined || verifiedDeployments.has(chainId);
    /** The chain of every finalized spend signed in this page, including copies pasted back into the planner. */
    const signedSpends = new Map();
    /** The signature being collected, if any. Changed input stops it and removes what was reviewed. */
    let signing;
    function signChanged() {
      signing?.abort();
      signing = undefined;
      reset("sign", $("sign"), $("sign-output"));
      handoffChanged();
    }
    let handoffSigning;
    function handoffChanged() {
      handoffSigning?.abort();
      handoffSigning = undefined;
      reset("handoff", $("handoff-review"), $("handoff-output"));
    }
    function stopScan() {
      $("scan-stop").hidden = true;
      reset("scan", $("scan"), $("scan-output"));
    }
    const planChanged = () => reset("plan", $("plan"), $("plan-output"));
    function showBackupFields(encrypted) {
      $("backup").hidden = !encrypted;
      $("backup-passphrase").value = "";
      $("plan").textContent = encrypted ? "Decrypt backup" : "Check and build";
    }
    /** Asks for a passphrase only while panel 3 holds an encrypted backup. Other data also clears what was typed. */
    function packageChanged() {
      planChanged();
      showBackupFields(G.isEncryptedBackup($("package").value));
    }
    // Panel 5 has its own data, so a change of network does not clear it.
    const catchUpChanged = () => reset("catch-up", $("catch-up"), $("catch-up-output"));

    function chainChanged() {
      const chain = presetChain();
      $("custom-chain").hidden = chain !== undefined;
      $("wallet-chain").hidden = chain !== undefined;
      $("chain-id").required = chain === undefined;
      clearWalletChain();
      $("rpc-url").value = chain?.rpc ?? "";
      $("from-block").value = chain?.firstBlock ?? 0;
      connectionChanged();
    }
    // Details typed for one chain ID must not describe the next one.
    function clearWalletChain() {
      for (const id of ["wallet-chain-name", "wallet-chain-symbol", "wallet-chain-rpc"]) $(id).value = "";
    }

    function walletChainConfig(chainId) {
      const [chainName, symbol, url] = ["wallet-chain-name", "wallet-chain-symbol", "wallet-chain-rpc"].map((id) =>
        ($(id).value ?? "").trim(),
      );
      if (!chainName && !symbol && !url) return undefined;
      // The details belong to the chain chosen in panel 1, and to no other.
      if (presetChain() || chainId !== chosenChainId()) return undefined;
      return { chainName, nativeCurrency: { name: symbol, symbol, decimals: 18 }, rpcUrls: [url] };
    }

    chainSelect.addEventListener("change", chainChanged);
    for (const id of ["chain-id", "rpc-url"]) $(id).addEventListener("input", connectionChanged);
    $("chain-id").addEventListener("input", clearWalletChain);
    $("account").addEventListener("input", accountChanged);
    for (const id of ["from-block", "to-block", "chunk-size"]) $(id).addEventListener("input", stopScan);

    // -------------------------------------------------------------- panel 1: probe

    function renderProbe(probe, rpcUrl) {
      const rows = [
        ["Chain", `${G.chainName(probe.chainId)} (${probe.chainId})`],
        ["RPC", G.redactRpcUrl(rpcUrl)],
        ["Block", String(probe.block.number)],
        ["Account", mono(G.checksumAddress(probe.account))],
        ["Balance", amount(probe.balance, probe.chainId)],
        ["Code", describeCode(probe.code)],
      ];
      const nodes = [pairs(rows)];
      if (!probe.state) return nodes;
      const { state, module } = probe;
      const hasModule = module.address !== G.ZERO_ADDRESS;
      const flags = [
        state.anchored ? "initialised" : "not initialised",
        state.upgraded && "upgraded",
        state.lock && "locked",
      ].filter(Boolean);
      nodes.push(
        el("h3", {}, "Account state"),
        pairs([
          ["Status", flags.join(", ")],
          ["Mode", state.modePq ? "post-quantum (MODE_PQ on)" : "classical (MODE_PQ off)"],
          ["Spend nonce", String(state.nonce)],
          ["Update nonce", String(state.updateNonce)],
          ["Key commitment, first 24 bytes", state.rotated ? mono(state.commitmentHigh) : "none stored"],
          ["PQ key root", probe.pqRoot === G.ZERO32 ? "none: no post-quantum keys" : mono(probe.pqRoot)],
          ["Module", hasModule ? mono(G.checksumAddress(module.address)) : "none installed"],
          ...(hasModule ? [["Module code hash", mono(module.codeHash)]] : []),
          ["Module generation", String(module.epoch)],
        ]),
        el("h3", {}, "Checks"),
        el(
          "ul",
          { class: "checks" },
          ...probe.checks.map(({ label, ok }) => el("li", {}, badge(ok ? "good" : "bad", ok ? "OK" : "FAILED"), " ", label)),
        ),
      );
      if (state.modePq && state.rotated) {
        nodes.push(note("info", "In post-quantum mode the stored key commitment is frozen and no longer controls the account."));
      }
      return nodes;
    }

    $("connection").addEventListener("submit", (event) => {
      event.preventDefault();
      run("probe", $("probe"), $("probe-output"), async (signal) => {
        const { rpc, ...options } = connection();
        const address = $("account").value.trim();
        return renderProbe(await G.probeAccount(rpc, { ...options, address, signal }), rpc.url);
      });
    });

    // -------------------------------------------------------------- panel 2: history

    function describeEvent({ name, fields }) {
      const isSet = (word) => word !== G.ZERO32;
      switch (name) {
        case "Configured":
          return [
            ["Keys", fields.n === 0 ? "post-quantum only" : `${fields.n} classical`],
            ...fields.slotHashes.slice(0, fields.n).map((hash, i) => [`Key ${i} hash`, mono(hash)]),
            ...fields.keyIds.map((id, i) => [`PQ key ${i} ID`, mono(id)]).filter((_, i) => isSet(fields.keyIds[i])),
          ];
        case "KeyChanged":
          return [
            ["Update", `${fields.updateNonce}: ${G.OP_NAMES[fields.op] ?? `unknown operation ${fields.op}`}`],
            ["Position", String(fields.index)],
            ...(isSet(fields.subject) ? [["Subject", mono(fields.subject)]] : []),
            ["New salt", mono(fields.newSalt)],
          ];
        case "PqChanged":
          return [
            ["PQ epoch", String(fields.pqEpoch)],
            ...fields.keyIds.map((id, i) => [`PQ key ${i} ID`, mono(id)]).filter((_, i) => isSet(fields.keyIds[i])),
          ];
        case "Upgraded":
          return [
            ["Epoch", String(fields.epoch)],
            ["Implementation", mono(G.checksumAddress(fields.implementation))],
            ["Code hash", mono(fields.codeHash)],
          ];
        default:
          return [
            ...(fields.epoch === undefined ? [] : [["Generation", String(fields.epoch)]]),
            ["Module", fields.module === G.ZERO_ADDRESS ? "none" : mono(G.checksumAddress(fields.module))],
            ["Code hash", mono(fields.codeHash)],
            ["Policy hash", mono(fields.initPolicyHash)],
          ];
      }
    }

    function renderHistory(result) {
      const nodes = [
        el(
          "p",
          {},
          `${result.events.length} events from block ${result.from_block} to ${result.to_block} on ${G.chainName(result.chain_id)}, read through ${result.rpc}`,
        ),
        result.complete
          ? note("good", `The birth and all signed updates reproduce the configuration at block ${result.to_block}. This page did not check signatures.`)
          : note("warn", "Incomplete: this history cannot be used to rebuild the account yet."),
      ];
      if (result.notes.length) nodes.push(list(result.notes));
      const download = el("button", { type: "button", class: "quiet" }, "Download JSON bundle");
      download.addEventListener("click", () => saveJson(result, `glaux-${result.chain_id}-${result.account}.json`));
      const collect = el("button", { type: "button", class: "quiet" }, "Add to panel 5");
      collect.addEventListener("click", () => {
        if (addDocuments([JSON.stringify(result)])) $("panel-catch-up").scrollIntoView();
      });
      const actions = el("div", { class: "actions" }, download, collect);
      if (result.complete) {
        const descriptor = el("button", { type: "button", class: "quiet" }, "Download SDK descriptor");
        descriptor.addEventListener("click", () => saveText(G.serializeDescriptor(result.descriptor), `glaux-descriptor-${result.account}.json`));
        const use = el("button", { type: "button", class: "quiet" }, "Use in panel 3");
        use.addEventListener("click", () => {
          $("package").value = JSON.stringify(result.descriptor, null, 2);
          packageChanged();
          $("panel-build").scrollIntoView();
          $("package").focus({ preventScroll: true });
        });
        actions.append(descriptor, use);
      }
      nodes.push(actions);
      nodes.push(
        el(
          "ol",
          { class: "timeline" },
          ...result.events.map((event) =>
            el(
              "li",
              {},
              el("h3", {}, event.name, " ", el("span", { class: "muted" }, `block ${event.block_number}`)),
              pairs([...describeEvent(event), ["Transaction", mono(event.tx_hash)]]),
            ),
          ),
        ),
      );
      return nodes;
    }

    const saveJson = (value, name) => saveText(JSON.stringify(value, null, 2) + "\n", name);

    function saveText(text, name) {
      const url = window.URL.createObjectURL(new window.Blob([text], { type: "application/json" }));
      const link = el("a", { href: url, download: name });
      document.body.append(link);
      link.click();
      link.remove();
      window.setTimeout(() => window.URL.revokeObjectURL(url), 1000);
    }

    $("scan-form").addEventListener("submit", (event) => {
      event.preventDefault();
      $("scan-stop").hidden = false;
      run("scan", $("scan"), $("scan-output"), async (signal, show) => {
        try {
          const { rpc, ...options } = connection();
          const history = await G.scanHistory(rpc, {
            ...options,
            address: $("account").value.trim(),
            fromBlock: $("from-block").value.trim(),
            toBlock: $("to-block").value.trim(),
            chunkSize: $("chunk-size").value.trim(),
            signal,
            onProgress: ({ from, to, done, events, requests, size }) => {
              const progress = el("progress", { max: to - from + 1, value: done - from + 1, "aria-label": "Scan progress" });
              show(progress, el("p", { class: "muted" }, `Block ${done} of ${to}. ${events} events, ${requests} requests, ${size} blocks each.`));
            },
          });
          return renderHistory(history);
        } finally {
          if (!signal.aborted) $("scan-stop").hidden = true;
        }
      });
    });
    $("scan-stop").addEventListener("click", () => {
      stopScan();
      $("scan-output").replaceChildren(note("info", "Scan stopped."));
    });

    // -------------------------------------------------------------- panel 3: calldata

    async function readTarget(pack, spend, signal) {
      if ($("target").value === "absent") return { chainId: chosenChainId(), anchored: false };
      const { rpc, ...options } = connection();
      const probe = await G.probeAccount(rpc, { ...options, address: pack.account, signal });
      if (probe.code.kind === "empty") return { chainId: probe.chainId, anchored: false };
      if (probe.code.kind !== "glaux") G.fail("wrong-state", `The account address holds something else. ${describeCode(probe.code)}`);
      return G.targetFromProbe(probe, pack, { spend });
    }

    const describeCall = (call, chainId) =>
      el(
        "li",
        {},
        `Send ${amount(call.value, chainId)} to `,
        mono(G.checksumAddress(call.to)),
        call.data === "0x" ? "" : ` with ${G.hexLength(call.data)} bytes of data, starting ${call.data.slice(0, 10)}`,
      );

    function renderStep(step, i, count, sendable) {
      const data = readOnly(step.data, "GlauxEntry calldata", 5);
      const command = readOnly(G.formatCastSend(step), "cast command", 6);
      const status = el("div", { "aria-live": "polite" });
      const nodes = [
        el("h3", {}, `Transaction ${i + 1} of ${count}: ${step.label}`),
        pairs([
          ["To", el("span", {}, "GlauxEntry ", mono(G.checksumAddress(step.to)))],
          ["Chain", `${G.chainName(step.chainId)} (${step.chainId})`],
          ["Calldata", `${G.hexLength(step.data)} bytes, no value attached`],
          ...(step.spend ? [["Spend valid until", new Date(step.spend.validUntil * 1000).toISOString()]] : []),
        ]),
      ];
      if (step.spend) {
        nodes.push(
          step.spend.calls.length
            ? el("ul", { class: "notes" }, ...step.spend.calls.map((call) => describeCall(call, step.chainId)))
            : el("p", { class: "muted" }, "The spend makes no calls."),
        );
      }
      nodes.push(
        el("div", { class: "field" }, el("div", { class: "row" }, el("span", {}, "Calldata"), copyButton(data)), data),
        el("div", { class: "field" }, el("div", { class: "row" }, el("span", {}, "cast command"), copyButton(command)), command),
      );
      if (!G.castFitsLinux(step.data)) nodes.push(note("warn", "This calldata is too long for one command argument on Linux."));

      const dryRun = el("button", { type: "button", class: "quiet" }, "Dry run");
      dryRun.addEventListener("click", async () => {
        dryRun.disabled = true;
        status.replaceChildren(el("p", { class: "muted" }, "Simulating…"));
        try {
          const { rpc, expectedChainId, verifyContracts } = connection();
          G.requireChain(step.chainId, expectedChainId, "the selected network");
          const result = await G.simulate(rpc, step, { verifyContracts });
          status.replaceChildren(
            result.ok
              ? note("good", `The dry run succeeded. Estimated gas: ${result.gas}.`)
              : note("bad", `The dry run reverted: ${result.reason}`),
          );
        } catch (error) {
          status.replaceChildren(note("bad", errorText(error)));
        } finally {
          dryRun.disabled = false;
        }
      });
      const actions = el("div", { class: "actions" }, dryRun);
      let send;
      if (window.ethereum && canSend(step.chainId)) {
        send = el("button", { type: "button", disabled: !sendable }, "Send with wallet");
        actions.append(send);
      }
      nodes.push(actions, status);
      return { node: el("section", { class: "step" }, ...nodes), send, status, step };
    }

    function wireSending(steps) {
      steps.forEach(({ send, status, step }, i) => {
        send?.addEventListener("click", async () => {
          send.disabled = true;
          status.replaceChildren(el("p", { class: "muted" }, "Waiting for the wallet…"));
          let sent;
          try {
            const result = await G.sendWithWallet(window.ethereum, step, {
              allowCustomChain: verifiedDeployments.has(step.chainId),
              chainConfig: G.chainById(step.chainId) ? undefined : walletChainConfig(step.chainId),
              onSent: (hash) => {
                sent = hash;
                status.replaceChildren(note("info", "Sent. Waiting for the receipt of ", mono(hash)));
              },
            });
            if (result.status === "success") {
              status.replaceChildren(note("good", "Mined: ", mono(result.hash)));
              if (steps[i + 1]?.send) steps[i + 1].send.disabled = false;
            } else if (result.status === "reverted") {
              status.replaceChildren(note("bad", "Reverted: ", mono(result.hash), ". Build the plan again before you retry."));
            } else {
              status.replaceChildren(note("warn", "Still not mined: ", mono(result.hash), ". Check it in your wallet."));
            }
          } catch (error) {
            // After sending, a retry could pay for the same transaction twice, so the button stays off.
            if (!sent) send.disabled = false;
            status.replaceChildren(note("bad", errorText(error), ...(sent ? [" Transaction: ", mono(sent)] : [])));
          }
        });
      });
    }

    function noSendButton(chainId) {
      if (!canSend(chainId)) {
        return "This page sends to the recorded testnets only, until panel 4 has matched all six contracts on another chain. Use the cast command, or run that check and build again.";
      }
      if (!window.ethereum) return "No browser wallet was found, so there is no send button. The cast command does the same.";
      return undefined;
    }

    /** The transactions of one chain, in order. Only the first can be sent until it is mined. */
    function renderSteps(steps) {
      const rendered = steps.map((step, i) => renderStep(step, i, steps.length, i === 0));
      wireSending(rendered);
      const hint = noSendButton(steps[0].chainId);
      return [...rendered.map(({ node }) => node), ...(hint ? [el("p", { class: "muted" }, hint)] : [])];
    }

    function renderPlan(pack, plan) {
      const nodes = [
        pairs([
          ["Read as", pack.source],
          ["Account", mono(G.checksumAddress(plan.account))],
          ["Birth segment", pack.birth ? (pack.birth.form === "native-pq" ? "post-quantum" : `${pack.birth.n} classical keys`) : "not included"],
          ["Signed updates", `${pack.blocks.length} in the data, ${plan.applied} already on this chain`],
          ...(pack.pqChanges.length ? [["PQ reserve changes", `${pack.pqChanges.length} in the data`]] : []),
          ...(pack.migra ? [["Migration", `signed MIGRA for PQ epoch ${pack.migra.epoch}`]] : []),
        ]),
        note("info", "Framing, key hashes and commitments were checked. Signatures were not: the account contract checks them."),
      ];
      const typed = $("account").value.trim().toLowerCase();
      if (typed && typed !== plan.account) nodes.push(note("warn", "This data is for a different account than the one in panel 1."));
      if (plan.warnings.length) nodes.push(list(plan.warnings));
      if (plan.steps.length === 0) {
        nodes.push(note("good", "Nothing to send: this data holds nothing that the account on this chain can still take."));
        return nodes;
      }
      nodes.push(...renderSteps(plan.steps));
      return nodes;
    }

    /** Puts the descriptor inside the backup in its place. The passphrase and the backup are gone after that. */
    async function openBackup(signal) {
      const { account, text } = await G.decryptBackup($("package").value, $("backup-passphrase").value);
      // Other data may have come in meanwhile.
      if (signal.aborted) return [];
      $("package").value = text;
      showBackupFields(false);
      const collect = el("button", { type: "button", class: "quiet" }, "Add to panel 5");
      collect.addEventListener("click", () => {
        if (addDocuments([text])) $("panel-catch-up").scrollIntoView();
      });
      return [
        note("good", "Backup decrypted. The recovery descriptor of ", mono(G.checksumAddress(account)), " is loaded above. Nothing was sent."),
        note("info", "Build transactions from it here, or add it to panel 5 to join it with a newer scan."),
        el("div", { class: "actions" }, collect),
      ];
    }

    $("plan-form").addEventListener("submit", (event) => {
      event.preventDefault();
      if (tasks.has("plan")) return;
      run("plan", $("plan"), $("plan-output"), async (signal) => {
        // Opening a backup stops here, so that it never leads straight to a request.
        if (G.isEncryptedBackup($("package").value)) return openBackup(signal);
        const pack = G.parsePackage($("package").value);
        const spendText = $("spend").value.trim();
        const spend = spendText ? G.parseSpend(spendText) : undefined;
        const signed = spend ?? pack.accountCalldata?.spend;
        if (signed && signedSpends.has(signed.hex)) signed.chainId = signedSpends.get(signed.hex);
        const expectedChainId = chosenChainId();
        const target = await readTarget(pack, spend, signal);
        const plan = G.planTransactions(pack, target, { spend, now: Math.floor(Date.now() / 1000), expectedChainId });
        return renderPlan(pack, plan);
      });
    });
    $("plan-form").addEventListener("reset", () => {
      planChanged();
      showBackupFields(false);
    });
    $("package").addEventListener("input", packageChanged);
    for (const id of ["spend", "target", "backup-passphrase"]) $(id).addEventListener("input", planChanged);
    $("package-file").addEventListener("change", () => {
      const input = $("package-file");
      const file = input.files[0];
      if (!file) return;
      input.value = "";
      $("backup-passphrase").value = "";
      run("plan", $("plan"), $("plan-output"), async (signal) => {
        // An encrypted backup is hex, so it may be larger than the descriptor inside.
        if (file.size > G.MAX_BACKUP_CHARS) return [note("bad", "The file is too large.")];
        const text = await file.text();
        if (signal.aborted) return [];
        const encrypted = G.isEncryptedBackup(text);
        if (file.size > G.MAX_JSON_CHARS && !encrypted) return [note("bad", "The file is too large.")];
        $("package").value = text;
        showBackupFields(encrypted);
        return [];
      });
    });

    // -------------------------------------------------------------- panel 4: deployment

    function renderDeployment(result) {
      const labels = { match: ["good", "MATCH"], mismatch: ["bad", "DIFFERENT CODE"], missing: ["bad", "NO CODE"] };
      const row = (item) =>
        el(
          "tr",
          {},
          el("th", { scope: "row" }, item.role),
          el("td", {}, el("strong", {}, item.name), el("br"), el("span", { class: "muted" }, item.purpose)),
          el(
            "td",
            {},
            mono(item.address),
            el("br"),
            el("span", { class: "muted" }, "code hash "),
            mono(item.codeHash),
            ...(item.status === "mismatch" ? [el("br"), el("span", { class: "muted" }, "found "), mono(item.found)] : []),
          ),
          el("td", {}, badge(...labels[item.status])),
        );
      const place = `${G.chainName(result.chainId)} (${result.chainId}), block ${result.block.number}`;
      return [
        result.ok
          ? note("good", `All six contracts match the pinned v0.6.0 code on ${place}.`)
          : note("bad", `The v0.6.0 deployment is not intact on ${place}.`),
        ...(result.recorded ? [] : [note("warn", "This chain is not one of the four recorded testnets.")]),
        el(
          "div",
          { class: "scroll" },
          el(
            "table",
            {},
            el("thead", {}, el("tr", {}, ...["Role", "Contract", "Pinned address and code", "Result"].map((text) => el("th", { scope: "col" }, text)))),
            el("tbody", {}, ...result.rows.map(row)),
          ),
        ),
      ];
    }

    $("verify").addEventListener("click", () => {
      run("verify", $("verify"), $("verify-output"), async (signal) => {
        const { rpc, expectedChainId } = connection();
        if (verifiedDeployments.delete(expectedChainId)) planChanged();
        const result = await G.verifyDeployment(rpc, { expectedChainId, signal });
        if (result.ok && !result.recorded && !signal.aborted) verifiedDeployments.add(result.chainId);
        return renderDeployment(result);
      });
    });

    // -------------------------------------------------------------- panel 5: all chains

    /** Adds JSON texts to the data in panel 5. Data that cannot be read leaves the field as it was. */
    function addDocuments(texts) {
      catchUpChanged();
      try {
        $("catch-up-data").value = G.joinDocuments([$("catch-up-data").value, ...texts]);
        return true;
      } catch (error) {
        $("catch-up-output").replaceChildren(note("bad", errorText(error)));
        $("panel-catch-up").scrollIntoView();
        return false;
      }
    }

    const CONFLICT_NAMES = { update: "Update", pq_reserve: "PQ epoch", migra: "MIGRA at PQ epoch" };
    const describeConflict = ({ kind, number, variants }) =>
      el(
        "li",
        {},
        `${CONFLICT_NAMES[kind]} ${number}: `,
        variants
          .map(({ seen_in: seenIn, op, subject, pq_root: pqRoot, module, new_salt: salt, signed_payload_hash: hash }) => {
            const what = [op, subject ?? pqRoot ?? module, salt && `salt ${salt}`, hash && `signed payload ${hash}`].filter(Boolean).join(" ");
            return `${what} (in ${seenIn.join(", ")})`;
          })
          .join(" against "),
      );

    function describePosition(chain) {
      if (chain.deployed === false) return "not deployed";
      if (chain.deployed === null) return "unknown";
      return [
        `update ${chain.update_nonce}`,
        chain.updates_behind > 0 && `${chain.updates_behind} behind`,
        chain.pq_epoch !== null && `PQ epoch ${chain.pq_epoch}`,
        chain.mode_pq && "post-quantum mode",
      ]
        .filter(Boolean)
        .join(", ");
    }

    /** `merge` runs on click, with the data the report was made from. */
    function mergedDownload(merge) {
      const status = el("div", { "aria-live": "polite" });
      const button = el("button", { type: "button", class: "quiet" }, "Download merged descriptor");
      button.addEventListener("click", () => {
        try {
          const { account, text, notes } = merge();
          saveText(text, `glaux-descriptor-${account}.json`);
          status.replaceChildren(
            note("good", "Merged descriptor saved. It is not encrypted: it holds no key, but it shows the history of the account."),
            ...(notes.length ? [list(notes)] : []),
          );
        } catch (error) {
          status.replaceChildren(note("bad", errorText(error)));
        }
      });
      return { button, status };
    }

    function renderCatchUp(report, merge) {
      const tones = { current: ["good", "UP TO DATE"], lagging: ["bad", "LAGGING"], blocked: ["bad", "BLOCKED"], unknown: ["bad", "NO DATA"] };
      const nodes = [
        pairs([
          ["Account", report.account ? mono(G.checksumAddress(report.account)) : "none"],
          ["Newest update seen", String(report.highest_update_nonce)],
          ["Newest PQ epoch seen", String(report.highest_pq_epoch)],
        ]),
        note("info", "Framing, key hashes and commitments were checked. Signatures were not: the account contract checks them."),
      ];
      if (report.stopped) nodes.push(note("bad", report.stopped));
      if (report.conflicts.length) nodes.push(el("ul", { class: "notes" }, ...report.conflicts.map(describeConflict)));
      if (report.other_logs) nodes.push(el("p", { class: "muted" }, `${report.other_logs} other logs, such as spends, were skipped.`));
      const row = (chain) =>
        el(
          "tr",
          {},
          el("th", { scope: "row" }, `${chain.name} (${chain.chain_id})`),
          el("td", {}, describePosition(chain)),
          el("td", {}, badge(...tones[chain.status])),
          el("td", {}, chain.reason ?? `${chain.transactions.length} to send`),
        );
      const heads = ["Chain", "Position", "Result", "Transactions"].map((text) => el("th", { scope: "col" }, text));
      const table = el("table", {}, el("thead", {}, el("tr", {}, ...heads)), el("tbody", {}, ...report.chains.map(row)));
      const download = el("button", { type: "button", class: "quiet" }, "Download JSON report");
      download.addEventListener("click", () => saveJson(report, `glaux-catch-up-${report.account}.json`));
      const merged = report.stopped ? {} : mergedDownload(merge);
      nodes.push(el("div", { class: "scroll" }, table), el("div", { class: "actions" }, download, merged.button));
      if (merged.status) nodes.push(merged.status);
      if (report.chains.some((chain) => chain.transactions.length)) {
        nodes.push(note("info", "The dry run uses the network and RPC of panel 1. Choose the chain there first."));
      }
      for (const chain of report.chains) {
        if (!chain.transactions.length) continue;
        nodes.push(el("h3", {}, `${chain.name} (${chain.chain_id})`));
        if (chain.warnings.length) nodes.push(list(chain.warnings));
        nodes.push(...renderSteps(chain.transactions.map((step) => ({ ...step, chainId: chain.chain_id }))));
      }
      return nodes;
    }

    $("catch-up-form").addEventListener("submit", (event) => {
      event.preventDefault();
      run("catch-up", $("catch-up"), $("catch-up-output"), async () => {
        const text = $("catch-up-data").value;
        const options = { absent: $("absent-chains").value };
        return renderCatchUp(G.planCatchUp(text, options), () => G.mergeDescriptor(text, options));
      });
    });
    for (const id of ["catch-up-data", "absent-chains"]) $(id).addEventListener("input", catchUpChanged);
    $("catch-up-files").addEventListener("change", async () => {
      const files = [...$("catch-up-files").files];
      if (!files.length) return;
      if (files.reduce((sum, file) => sum + file.size, 0) > G.MAX_JSON_CHARS) {
        catchUpChanged();
        $("catch-up-output").replaceChildren(note("bad", "The files are too large."));
      } else {
        addDocuments(await Promise.all(files.map((file) => file.text())));
      }
      $("catch-up-files").value = "";
    });

    // -------------------------------------------------------------- panel 6: sign

    function signOpChanged() {
      const op = $("sign-op").value;
      const spend = op === "spend";
      $("sign-replace").hidden = spend;
      $("sign-spend").hidden = !spend;
      $("sign-seat").disabled = op !== "replace";
      $("sign-candidate").hidden = op === "remove";
      signChanged();
    }

    function draftFromForm() {
      const data = $("sign-data").value;
      const pack = G.parsePackage(data);
      const voters = [$("sign-voter-a").value, $("sign-voter-b").value];
      const expectedAccount = $("account").value.trim() || undefined;
      if ($("sign-op").value === "spend") {
        const draft = G.draftSpend(pack, {
          voters,
          expectedAccount,
          chainId: chosenChainId(),
          nonce: $("sign-nonce").value.trim(),
          validUntil: $("sign-valid-until").value.trim(),
          calls: $("sign-calls").value,
          now: Math.floor(Date.now() / 1000),
        });
        return { data, draft };
      }
      if (!$("sign-salt").value.trim()) {
        $("sign-salt").value = G.bytesToHex(window.crypto.getRandomValues(new Uint8Array(32)));
      }
      const op = G.OP[$("sign-op").value.toUpperCase()];
      const draft = G.draftConfig(pack, {
        op,
        voters,
        expectedAccount,
        index: op === G.OP.REPLACE ? $("sign-seat").value : 3,
        newKind: $("sign-new-kind").value,
        newKey: $("sign-new-key").value.trim(),
        newSalt: $("sign-salt").value.trim(),
      });
      return { data, draft };
    }

    const describeSigner = ({ role, kind, key }) => [
      role === "the new key" ? "New key proves" : `Signs: ${role}`,
      el("span", {}, `${G.KIND_NAMES[kind]} `, mono(kind === G.KIND.SECP256K1_EIP712 ? G.checksumAddress(key) : key)),
    ];

    /** A passkey is bound to the domain it was made on. */
    function passkeyNote(rpId) {
      const host = window.location?.hostname || "a local file";
      if (rpId && rpId !== host) {
        return note(
          "warn",
          `RP domain mismatch: the passkeys were enrolled on ${rpId}, this page runs on ${host}. The browser allows this only if ${rpId} is a parent domain of this host.`,
        );
      }
      return note(
        "warn",
        `A passkey signs only for the domain it was enrolled on. This page runs on ${host}. If that was another domain, enter it above or open the page there.`,
      );
    }

    function reviewDraft(draft, rpId, signers = draft.signers) {
      const rows = [["Account", mono(G.checksumAddress(draft.account))]];
      if (draft.type === "spend") {
        rows.push(
          ["Operation", "Spend"],
          ["Chain", `${G.chainName(draft.chainId)} (${draft.chainId})`],
          ["Spend nonce", String(draft.nonce)],
          ["Valid until", `${new Date(draft.validUntil * 1000).toISOString()} (${draft.validUntil})`],
          ["Calls hash", mono(draft.callsHash)],
        );
      } else {
        rows.push(
          ["Operation", `${G.OP_NAMES[draft.op]} the key at seat ${draft.index}`],
          ["Chain", "every chain: no chain ID is signed"],
          ["Update nonce", String(draft.updateNonce)],
          ["New slot hash", mono(draft.subject)],
          ["New salt", mono(draft.newSalt)],
        );
      }
      rows.push(...draft.signers.map(describeSigner));
      const nodes = [el("h3", {}, "Review before signing"), pairs(rows)];
      if (draft.type === "spend") {
        nodes.push(
          draft.calls.length
            ? el(
                "ol",
                { class: "notes" },
                ...draft.calls.map((call) =>
                  el(
                    "li",
                    {},
                    `Send ${amount(call.value, draft.chainId)} to `,
                    mono(G.checksumAddress(call.to)),
                    `, at least ${call.minCallGas} gas, data `,
                    mono(call.data),
                  ),
                ),
              )
            : el("p", { class: "muted" }, "The spend makes no calls."),
        );
      }
      if (signers.some(({ kind }) => kind === G.KIND.P256_WEBAUTHN)) nodes.push(passkeyNote(rpId));
      const place = draft.type === "spend" ? `nonce ${draft.nonce} on this chain` : `update ${draft.updateNonce}`;
      nodes.push(
        note(
          "warn",
          `This browser records what you sign before it asks for a signature. Afterwards it refuses anything else at ${place}, even if you decline. Check every line first.`,
        ),
      );

      return nodes;
    }

    function signingOptions(controller, onWarning) {
      return {
        context: window,
        provider: window.ethereum,
        credentials: window.navigator?.credentials,
        crypto: window.crypto,
        storage: G.signingStorage(window),
        credentialIds: [$("sign-credential-a"), $("sign-credential-b"), $("sign-credential-new")].map(
          (field) => field.value.trim() || undefined,
        ),
        rpId: $("sign-rp-id").value.trim() || undefined,
        signal: controller.signal,
        onWarning,
      };
    }

    function signingActions(actions, setController) {
      const status = el("div", { "aria-live": "polite" });
      const buttons = actions.map(([label, work]) => {
        const button = el("button", { type: "button" }, label);
        button.addEventListener("click", async () => {
          if (button.disabled) return;
          buttons.forEach((item) => { item.disabled = true; });
          const controller = new AbortController();
          setController(controller);
          const warnings = [];
          const onWarning = ({ expectedRpId }) => warnings.push(note(
            "warn", `RP domain mismatch: the authenticator's RP ID hash differs from ${expectedRpId}.`,
          ));
          status.replaceChildren(el("p", { class: "muted" }, "Waiting for the signatures…"));
          try {
            const result = await work(signingOptions(controller, onWarning));
            if (!controller.signal.aborted) status.replaceChildren(...warnings, ...result);
          } catch (error) {
            if (!controller.signal.aborted) status.replaceChildren(...warnings, note("bad", errorText(error)));
          } finally {
            buttons.forEach((item) => { item.disabled = false; });
          }
        });
        return button;
      });
      return [el("div", { class: "actions" }, ...buttons), status];
    }

    function renderDraft({ data, draft }) {
      return [
        ...reviewDraft(draft, $("sign-rp-id").value.trim()),
        ...signingActions([
          ["Sign with these two keys", async (env) => renderSigned(data, draft, await G.signDraft(draft, env))],
          ["Sign first vote and export handoff", async (env) => renderHandoffExport(await G.createSigningHandoff(draft, env))],
        ], (controller) => {
          handoffChanged();
          signing = controller;
        }),
      ];
    }

    function renderHandoffExport(text) {
      const json = readOnly(text, "Signing handoff JSON", 5);
      const frames = G.handoffQrFrames(text);
      const frameText = readOnly("", "Current QR frame text", 3);
      const svgElement = (name, attrs) => {
        const node = document.createElementNS("http://www.w3.org/2000/svg", name);
        for (const [key, value] of Object.entries(attrs)) node.setAttribute(key, value);
        return node;
      };
      const figure = el("div", { class: "handoff-qr" });
      const label = el("span", { "aria-live": "polite" });
      const previous = el("button", { type: "button", class: "quiet" }, "Previous frame");
      const next = el("button", { type: "button", class: "quiet" }, "Next frame");
      let index = 0;
      function showFrame() {
        const frame = frames[index];
        const { path, viewSize } = G.encodeQr(frame);
        const title = `QR frame ${index + 1} of ${frames.length}`;
        const svg = svgElement("svg", { viewBox: `0 0 ${viewSize} ${viewSize}`, role: "img", "aria-label": title });
        svg.append(
          svgElement("rect", { width: viewSize, height: viewSize, fill: "white" }),
          svgElement("path", { d: path, fill: "black" }),
        );
        figure.replaceChildren(svg);
        label.replaceChildren(`${index + 1}/${frames.length}`);
        frameText.value = frame;
        previous.disabled = index === 0;
        next.disabled = index === frames.length - 1;
      }
      previous.addEventListener("click", () => { if (index > 0) { index--; showFrame(); } });
      next.addEventListener("click", () => { if (index + 1 < frames.length) { index++; showFrame(); } });
      showFrame();
      const download = el("button", { type: "button", class: "quiet" }, "Download JSON");
      download.addEventListener("click", () => saveText(text, "glaux-signing-handoff.json"));
      return [
        el("h3", {}, "Export Handoff (JSON / QR)"),
        el("div", { class: "actions" }, copyButton(json, "Copy JSON"), download),
        json,
        figure,
        el("div", { class: "actions" }, previous, label, next, copyButton(frameText, "Copy frame")),
        frameText,
      ];
    }

    function renderSigned(data, draft, { calldata, block, path }) {
      const spend = draft.type === "spend";
      const spendHex = spend ? G.decodeAccountCalldata(calldata).spend.hex : undefined;
      if (spendHex) signedSpends.set(spendHex, draft.chainId);
      const output = readOnly(calldata, `${path ?? (spend ? "glaux.spend" : "glaux.config")} calldata`, 6);
      const next = () => (spend ? data : G.appendBlock(data, block));
      const action = (label, work) => {
        const button = el("button", { type: "button", class: "quiet" }, label);
        button.addEventListener("click", () => {
          try {
            work();
          } catch (error) {
            button.textContent = errorText(error);
          }
        });
        return button;
      };
      const actions = el(
        "div",
        { class: "actions" },
        action("Use in panel 3", () => {
          $("package").value = next();
          if (spend) $("spend").value = spendHex;
          packageChanged();
          $("panel-build").scrollIntoView();
        }),
      );
      if (!spend) {
        actions.append(
          action("Save updated recovery data", () => saveText(next(), `glaux-recovery-${draft.account}.json`)),
          action("Continue from the new configuration", () => {
            $("sign-data").value = next();
            $("sign-salt").value = "";
            signChanged();
          }),
        );
      }
      return [
        note("good", "Signed, and both signatures and any new key proof were checked here. Nothing was sent."),
        el("div", { class: "field" }, el("div", { class: "row" }, el("span", {}, "Calldata"), copyButton(output)), output),
        actions,
      ];
    }

    $("sign-form").addEventListener("submit", (event) => {
      event.preventDefault();
      signChanged();
      run("sign", $("sign"), $("sign-output"), async () => renderDraft(draftFromForm()));
    });
    const handoffConflicts = new Map();
    $("handoff-form").addEventListener("submit", (event) => {
      event.preventDefault();
      signChanged();
      run("handoff", $("handoff-review"), $("handoff-output"), async (signal) => {
        const entered = $("handoff-input").value.trim();
        const text = entered.startsWith("GLXH1:") ? G.reassembleHandoffQr(entered) : entered;
        const data = $("sign-data").value;
        const pack = G.parsePackage(data);
        const options = {
          expectedAccount: $("account").value.trim() || undefined,
          resolveSpendChain: chosenChainId,
          crypto: window.crypto,
          conflicts: handoffConflicts,
          signal,
        };
        const { handoff, draft } = await G.reviewSigningHandoff(text, pack, options);
        const spend = draft.type === "spend";
        const pendingUpdates = spend ? G.parseDecimal($("handoff-updates").value.trim() || "0", "pending updates", {
          max: Math.min(pack.blocks.length, 255),
        }) : 0;
        const details = [
          ["Handoff digest", mono(handoff.digest_check)],
          ...(pendingUpdates ? [["Pending updates", `${draft.updateNonce - pendingUpdates + 1} through ${draft.updateNonce}`]] : []),
        ];
        return [
          note("good", "The first signature and opening were verified locally."),
          ...reviewDraft(draft, $("sign-rp-id").value.trim(), [draft.signers[1]]),
          pairs(details),
          ...signingActions([["Sign as the second voter", async (env) => renderSigned(data, draft,
            await G.completeSigningHandoff(text, pack, { ...options, ...env, pendingUpdates }))]],
          (controller) => { handoffSigning = controller; }),
        ];
      });
    });
    $("handoff-input").addEventListener("input", handoffChanged);
    $("handoff-updates").addEventListener("input", handoffChanged);
    $("sign-op").addEventListener("change", signOpChanged);
    for (const id of ["sign-voter-a", "sign-voter-b", "sign-seat", "sign-new-kind"]) {
      $(id).addEventListener("change", signChanged);
    }
    for (const id of [
      "sign-data", "sign-voter-a", "sign-voter-b", "sign-seat", "sign-new-kind", "sign-new-key", "sign-salt",
      "sign-nonce", "sign-valid-until", "sign-calls", "sign-credential-a", "sign-credential-b", "sign-credential-new",
      "sign-rp-id",
    ]) $(id).addEventListener("input", signChanged);
    $("sign-use-package").addEventListener("click", () => {
      $("sign-data").value = $("package").value;
      signChanged();
    });

    // -------------------------------------------------------------- panel 7: recovery capsule

    /** The capsule that passed the offline check, if any. */
    let capsule;

    const FRESHNESS = {
      live_fresh: ["good", "The chain is exactly where the capsule ends, at the block read."],
      // Never returned by the comparison. The page shows it in place of live_fresh when the read itself is in doubt.
      live_unconfirmed: ["warn", "The account stands where the capsule ends at the block read, but that read does not " +
        "show the capsule to be current. The warnings below say why."],
      chain_lagging: ["warn", "The chain is at an earlier step of the capsule."],
      unanchored_counterfactual: ["warn", "The account is not initialised on this chain."],
      offline_unverified_freshness: ["warn", "Checked offline only. The capsule may be out of date."],
      stale_against_chain: ["bad", "The chain is ahead of the history in the capsule."],
      diverged_from_chain: ["bad", "The chain disagrees with the history or snapshots in the capsule."],
      mismatch: ["bad", "The two RPCs disagree. No freshness is reported."],
    };
    const freshness = (status) => {
      const [tone, text] = FRESHNESS[status];
      return el("p", {}, badge(tone, status), " ", text);
    };
    const signatureNote = () =>
      note("info", "signatures_checked: false. Framing, hashes and commitments were checked here, signatures were not.");

    // A capsule names its own account and deployment, and whoever made the file chose both. The account is therefore
    // held against panel 1, and only the pinned deployment can be reported as fresh.
    const panelAccount = () => ($("account").value ?? "").trim();
    const OTHER_ACCOUNT = "This capsule was made for another account than the one in panel 1, so it is refused. " +
      "Correct the account in panel 1, or clear it, to check this capsule.";
    const NO_PANEL_ACCOUNT = "No account is entered in panel 1, so nothing ties this capsule to your account: the " +
      "capsule itself names the account shown here. Enter your account in panel 1 to refuse a capsule made for another one.";
    const CUSTOM_DEPLOYMENT = `This capsule uses a custom deployment, not the pinned v${G.PROTOCOL_VERSION} deployment. ` +
      `The page cannot check those contracts, so nothing here shows a glaux v${G.PROTOCOL_VERSION} account and the ` +
      "capsule is never reported as fresh.";

    /** "bound" when panel 1 holds the account of the capsule, "unbound" when it holds none, "other" in every other case. */
    function capsuleBinding(verified) {
      const entered = panelAccount();
      if (!entered) return "unbound";
      try {
        return G.parseAddress(entered, "account address") === verified.account ? "bound" : "other";
      } catch {
        return "other";
      }
    }
    const bindingNotes = (binding) => binding === "unbound" ? [note("warn", NO_PANEL_ACCOUNT)] : [];
    const pinnedDeployment = (verified) => G.isPinnedDeployment(verified.descriptor.deployment);

    function renderCapsule(verified) {
      const binding = capsuleBinding(verified);
      if (binding === "other") return [note("bad", OTHER_ACCOUNT)];
      const use = el("button", { type: "button", class: "quiet" }, "Use in panel 3");
      use.addEventListener("click", () => {
        if (capsule !== verified) return;
        if (capsuleBinding(verified) === "other") {
          $("capsule-output").replaceChildren(note("bad", OTHER_ACCOUNT));
          return;
        }
        $("package").value = G.canonicalJson(verified.descriptor);
        packageChanged();
        $("panel-build").scrollIntoView();
      });
      const pinned = pinnedDeployment(verified);
      return [
        freshness(verified.status),
        pairs([
          ["Account", mono(G.checksumAddress(verified.account))],
          ["Deployment", pinned ? `pinned v${G.PROTOCOL_VERSION}` : "custom, not pinned"],
          ["Capsule digest", mono(verified.capsule_digest)],
          ["Head digest", mono(verified.head_digest)],
          ["Steps after the birth", String(verified.lineage.length - 1)],
          ["Newest update", String(verified.head.update_nonce)],
          ["Newest PQ epoch", String(verified.head.pq_epoch)],
        ]),
        ...bindingNotes(binding),
        ...(pinned ? [] : [note("warn", CUSTOM_DEPLOYMENT)]),
        signatureNote(),
        el("div", { class: "actions" }, use),
      ];
    }

    function blockTime(age) {
      const time = age.time ?? "not a calendar date";
      return age.seconds < 0
        ? `${time} (${G.formatDuration(-age.seconds)} ahead of the clock of this device)`
        : `${time} (${G.formatDuration(age.seconds)} ago)`;
    }

    /** Why a read is no evidence of the present state of a glaux account. With any of these, nothing is shown as fresh. */
    function liveCautions(verified, anchor, age) {
      const cautions = [];
      if (age.status === "stale") {
        cautions.push(`The block read is ${G.formatDuration(age.seconds)} old. A ${age.blockTag} block is expected to be ` +
          `at most ${G.formatDuration(age.limitSeconds)} old, so the RPC may be stuck or behind and its answer is not ` +
          "taken as current. Check the clock of this device as well.");
      }
      if (age.status === "future") {
        cautions.push(`The block read is dated ${G.formatDuration(-age.seconds)} ahead of the clock of this device. ` +
          "The clock or the RPC is wrong, so the answer is not taken as current.");
      }
      if (verified && (!pinnedDeployment(verified) || anchor.implementation !== G.IMPLEMENTATION)) {
        cautions.push(CUSTOM_DEPLOYMENT);
      }
      return cautions;
    }

    /** `rpcs` names the two RPCs that agreed on the anchor. Without it, one RPC answered. */
    function renderLive(verified, anchor, { blockTag, rpcs }) {
      const binding = verified && capsuleBinding(verified);
      if (binding === "other") G.fail("other-account", OTHER_ACCOUNT);
      const age = G.blockAge(anchor.block, blockTag, Date.now());
      const cautions = liveCautions(verified, anchor, age);
      const warnings = cautions.map((text) => note("warn", text));
      // Two RPCs can agree on an old block or on unchecked contracts. That is not shown in green either.
      const lead = rpcs ? [note(cautions.length ? "info" : "good", `Both RPCs gave the same answers: ${rpcs.join(" and ")}.`)] : [];
      const trail = rpcs ? [] : [note("warn", "One RPC answered, and an RPC can lie.")];
      const rows = [
        ["Chain", `${G.chainName(anchor.chainId)} (${anchor.chainId})`],
        ["Block", String(anchor.block.number)],
        ["Block hash", mono(anchor.block.hash)],
        ["Block time", blockTime(age)],
        ["Account", mono(G.checksumAddress(anchor.account))],
        ["Status", anchor.anchored ? "initialised" : "not initialised"],
        ...(anchor.anchored
          ? [
              ["Update nonce", String(anchor.state.updateNonce)],
              ["Mode", anchor.state.modePq ? "post-quantum" : "classical"],
              ["PQ key root", mono(anchor.pqRoot)],
            ]
          : []),
      ];
      if (!verified) {
        return [...lead, pairs(rows), ...warnings, note("info", "No capsule is loaded, so freshness is not judged."), ...trail];
      }
      const verdict = G.judgeCapsuleAgainstAnchor(verified, anchor);
      if (verdict.reason) rows.push(["Reason", verdict.reason]);
      if (verdict.status === "chain_lagging") {
        rows.push(["Last applied checkpoint", String(verdict.matchedLineageIndex)],
          ["Pending updates", String(verdict.aheadByUpdates)], ["Pending PQ epochs", String(verdict.aheadByPqEpochs)]);
      }
      const status = verdict.status === "live_fresh" && cautions.length ? "live_unconfirmed" : verdict.status;
      return [...lead, freshness(status), pairs(rows), ...warnings, ...bindingNotes(binding), signatureNote(), ...trail];
    }

    function renderMismatch({ diffs, rpcs, reason }) {
      const drift = reason === "block-drift"
        ? [note("bad", `The two RPCs resolved the block more than ${G.MAX_DUAL_RPC_BLOCK_DRIFT} blocks apart. One of them ` +
            "is out of date or does not tell the truth, so nothing was compared. If the block was just moving, try again.")]
        : [];
      return [
        freshness("mismatch"),
        pairs([["RPC A", rpcs[0]], ["RPC B", rpcs[1]]]),
        list(diffs.map(({ field, a, b }) => `${field}: ${a ?? "none"} on A, ${b ?? "none"} on B`)),
        ...drift,
      ];
    }

    // The offline result names the account it was held against, so it follows the account in panel 1.
    $("account").addEventListener("input", () => {
      if (capsule) $("capsule-output").replaceChildren(...renderCapsule(capsule));
    });

    $("capsule-file").addEventListener("change", () => {
      const input = $("capsule-file");
      const file = input.files[0];
      if (!file) return;
      input.value = "";
      capsule = undefined;
      liveChanged();
      run("capsule", input, $("capsule-output"), async (signal) => {
        if (file.size > G.MAX_CAPSULE_FRAME_BYTES) return [note("bad", "The file is too large for a capsule.")];
        const bytes = new Uint8Array(await file.arrayBuffer());
        if (signal.aborted) return [];
        try {
          capsule = G.verifyCapsuleOffline(bytes, { expectedAccount: panelAccount() || undefined });
        } catch (error) {
          throw error?.code === "other-account" ? new G.InputError("other-account", OTHER_ACCOUNT) : error;
        }
        liveChanged();
        return renderCapsule(capsule);
      });
    });

    $("capsule-form").addEventListener("submit", (event) => {
      event.preventDefault();
      run("capsule-live", $("capsule-check"), $("capsule-live-output"), async (signal) => {
        const verified = capsule;
        // The account in panel 1 may have changed since the file was checked.
        if (verified && capsuleBinding(verified) === "other") G.fail("other-account", OTHER_ACCOUNT);
        const { rpc, expectedChainId } = connection();
        const blockTag = $("capsule-tag").value || "finalized";
        const options = {
          account: verified?.account ?? panelAccount(),
          implementation: verified?.descriptor.deployment.implementation,
          policyThrough: verified?.head.update_nonce,
          expectedChainId,
          blockTag,
          signal,
        };
        const second = ($("capsule-rpc-b").value ?? "").trim();
        if (!second) return renderLive(verified, await G.readAnchor(rpc, options), { blockTag });
        const dual = await G.verifyDualRpc(rpc, G.createRpc(second), options);
        if (!dual.ok) return renderMismatch(dual);
        return renderLive(verified, dual.anchor, { blockTag, rpcs: dual.rpcs });
      });
    });
    $("capsule-rpc-b").addEventListener("input", liveChanged);
    $("capsule-tag").addEventListener("change", liveChanged);

    signOpChanged();
    chainChanged();
    showBackupFields(G.isEncryptedBackup($("package").value));
    $("loading").hidden = true;
    for (const control of document.querySelectorAll("fieldset[data-app]")) control.disabled = false;
  }

  Object.assign(G, { formatEther, formatDuration, describeCode, startUi });
})(globalThis);
