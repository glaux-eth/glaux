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
      return `Unexpected error: ${String(error?.message ?? error).slice(0, 300)}`;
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
    chainSelect.append(el("option", { value: "custom" }, "Another network, by RPC URL"));

    const presetChain = () => G.CHAINS.find((chain) => chain.key === chainSelect.value);
    const connection = () => ({ rpc: G.createRpc($("rpc-url").value.trim()), expectedChainId: presetChain()?.id });

    // A result never outlives the inputs it was made from.
    function connectionChanged() {
      reset("verify", $("verify"), $("verify-output"));
      accountChanged();
    }
    function accountChanged() {
      reset("probe", $("probe"), $("probe-output"));
      stopScan();
      planChanged();
    }
    function stopScan() {
      $("scan-stop").hidden = true;
      reset("scan", $("scan"), $("scan-output"));
    }
    const planChanged = () => reset("plan", $("plan"), $("plan-output"));

    function chainChanged() {
      const chain = presetChain();
      $("rpc-url").value = chain?.rpc ?? "";
      $("from-block").value = chain?.firstBlock ?? 0;
      connectionChanged();
    }
    chainSelect.addEventListener("change", chainChanged);
    $("rpc-url").addEventListener("input", connectionChanged);
    $("account").addEventListener("input", accountChanged);
    for (const id of ["from-block", "to-block", "chunk-size"]) $(id).addEventListener("input", stopScan);

    // -------------------------------------------------------------- panel 1: probe

    function renderProbe(probe) {
      const rows = [
        ["Chain", `${G.chainName(probe.chainId)} (${probe.chainId})`],
        ["Block", String(probe.block.number)],
        ["Account", mono(G.checksumAddress(probe.account))],
        ["Balance", `${formatEther(probe.balance)} ETH`],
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
        const { rpc, expectedChainId } = connection();
        const address = $("account").value.trim();
        return renderProbe(await G.probeAccount(rpc, { address, expectedChainId, signal }));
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
          `${result.events.length} events from block ${result.from_block} to ${result.to_block} on ${G.chainName(result.chain_id)}.`,
        ),
        result.complete
          ? note("good", `The birth and all signed updates reproduce the configuration at block ${result.to_block}. This page did not check signatures.`)
          : note("warn", "Incomplete: this history cannot be used to rebuild the account yet."),
      ];
      if (result.notes.length) nodes.push(list(result.notes));
      const download = el("button", { type: "button", class: "quiet" }, "Download JSON bundle");
      download.addEventListener("click", () => saveJson(result, `glaux-${result.chain_id}-${result.account}.json`));
      const actions = el("div", { class: "actions" }, download);
      if (result.complete) {
        const descriptor = el("button", { type: "button", class: "quiet" }, "Download SDK descriptor");
        descriptor.addEventListener("click", () => saveJson(result.descriptor, `glaux-descriptor-${result.account}.json`));
        const use = el("button", { type: "button", class: "quiet" }, "Use in panel 3");
        use.addEventListener("click", () => {
          $("package").value = JSON.stringify(result.descriptor, null, 2);
          planChanged();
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

    function saveJson(value, name) {
      const url = window.URL.createObjectURL(new window.Blob([JSON.stringify(value, null, 2) + "\n"], { type: "application/json" }));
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
          const { rpc, expectedChainId } = connection();
          const history = await G.scanHistory(rpc, {
            address: $("account").value.trim(),
            expectedChainId,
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

    async function readTarget(pack, signal) {
      if ($("target").value === "absent") {
        const chain = presetChain();
        if (!chain) G.fail("wrong-chain", "choose one of the four testnets in panel 1");
        return { chainId: chain.id, anchored: false };
      }
      const { rpc, expectedChainId } = connection();
      const probe = await G.probeAccount(rpc, { address: pack.account, expectedChainId, signal });
      if (probe.code.kind === "empty") return { chainId: probe.chainId, anchored: false };
      if (probe.code.kind !== "glaux") G.fail("wrong-state", `The account address holds something else. ${describeCode(probe.code)}`);
      const failed = probe.checks.find((check) => !check.ok);
      if (failed) G.fail("wrong-state", `A check failed on the account: ${failed.label}.`);
      return G.targetFromProbe(probe);
    }

    const describeCall = (call) =>
      el(
        "li",
        {},
        `Send ${formatEther(call.value)} ETH to `,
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
          ["Calldata", `${G.hexLength(step.data)} bytes, 0 ETH attached`],
          ...(step.spend ? [["Spend valid until", new Date(step.spend.validUntil * 1000).toISOString()]] : []),
        ]),
      ];
      if (step.spend) {
        nodes.push(
          step.spend.calls.length
            ? el("ul", { class: "notes" }, ...step.spend.calls.map(describeCall))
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
          const result = await G.simulate(connection().rpc, step);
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
      if (window.ethereum) {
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
      const steps = plan.steps.map((step, i) => renderStep(step, i, plan.steps.length, i === 0));
      wireSending(steps);
      nodes.push(...steps.map(({ node }) => node));
      if (!window.ethereum) nodes.push(el("p", { class: "muted" }, "No browser wallet was found, so there is no send button. The cast command does the same."));
      return nodes;
    }

    $("plan-form").addEventListener("submit", (event) => {
      event.preventDefault();
      run("plan", $("plan"), $("plan-output"), async (signal) => {
        const pack = G.parsePackage($("package").value);
        const spendText = $("spend").value.trim();
        const spend = spendText ? G.parseSpend(spendText) : undefined;
        const target = await readTarget(pack, signal);
        const plan = G.planTransactions(pack, target, { spend, now: Math.floor(Date.now() / 1000) });
        return renderPlan(pack, plan);
      });
    });
    for (const id of ["package", "spend", "target"]) $(id).addEventListener("input", planChanged);
    $("package-file").addEventListener("change", async () => {
      const file = $("package-file").files[0];
      if (!file) return;
      planChanged();
      if (file.size > G.MAX_JSON_CHARS) {
        $("plan-output").replaceChildren(note("bad", "The file is too large."));
      } else {
        $("package").value = await file.text();
      }
      $("package-file").value = "";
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
        return renderDeployment(await G.verifyDeployment(rpc, { expectedChainId, signal }));
      });
    });

    chainChanged();
    $("loading").hidden = true;
    for (const control of document.querySelectorAll("fieldset[data-app]")) control.disabled = false;
  }

  Object.assign(G, { formatEther, describeCode, startUi });
})(globalThis);
