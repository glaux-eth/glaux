// SPDX-License-Identifier: MIT
// Sends one planned transaction through an EIP-1193 wallet. The wallet holds the key and asks for confirmation.
// The sender only pays gas: the account accepts the calldata because of the signatures inside it.
(function (root) {
  "use strict";
  const G = (root.GlauxRecovery = root.GlauxRecovery || {});
  const { fail, parseHex, parseSafeQuantity, checkKeys } = G;

  const wait = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

  const isText = (value, max) => typeof value === "string" && value.trim() !== "" &&
    value.length <= max && !/[\p{Cc}\p{Cf}]/u.test(value);

  /** The wallet_addEthereumChain parameter of EIP-3085, built only from fields that were checked. */
  function walletChainEntry(chainId, config) {
    const bad = (message) => fail("bad-chain-config", `wallet chain details: ${message}`);
    checkKeys(config, "wallet chain details", ["chainName", "nativeCurrency", "rpcUrls"]);
    const { chainName, nativeCurrency, rpcUrls } = config;
    checkKeys(nativeCurrency, "native currency", ["name", "symbol", "decimals"]);
    const { name, symbol, decimals } = nativeCurrency;
    if (!isText(chainName, 100)) bad("a chain name is needed");
    if (!isText(name, 100) || !isText(symbol, 11)) bad("the name and symbol of the native coin are needed");
    if (!Number.isInteger(decimals) || decimals < 0 || decimals > 36) bad("decimals must be from 0 to 36");
    if (!Array.isArray(rpcUrls) || rpcUrls.length === 0 || rpcUrls.length > 8) bad("one to eight RPC URLs are needed");
    return {
      chainId: G.quantity(chainId),
      chainName: chainName.trim(),
      nativeCurrency: { name: name.trim(), symbol: symbol.trim(), decimals },
      rpcUrls: Array.from(rpcUrls, (url) => {
        if (typeof url !== "string" || !/^https?:\/\/[^/\\]/i.test(url) || /[\p{Cc}\\#]/u.test(url)) {
          fail("bad-url", "wallet RPC URL: expected an absolute HTTPS or loopback HTTP URL");
        }
        return G.parseRpcUrl(url);
      }),
    };
  }

  /**
   * Puts the wallet on `chainId`. The chain is added only when the wallet does not know it (error 4902) and checked
   * details were given. Whatever the wallet answers, its chain ID is read again at the end.
   */
  async function ensureWalletChain(provider, chainId, { chainConfig, request } = {}) {
    if (!request && typeof provider?.request !== "function") fail("no-wallet", "no browser wallet was found");
    const ask = request ?? ((method, params = []) => provider.request({ method, params }));
    const wanted = G.parseDecimal(chainId, "chain ID", { min: 1 });
    const current = async () => {
      const id = parseSafeQuantity(await ask("eth_chainId"), "wallet chain ID");
      if (id === 0) fail("bad-quantity", "wallet chain ID: expected a positive chain ID");
      return id;
    };
    const declined = () => fail("wallet-declined", "the request was declined in the wallet");
    const switchChain = () => ask("wallet_switchEthereumChain", [{ chainId: G.quantity(wanted) }]);
    const attempt = async (work) => {
      try {
        await work();
      } catch (error) {
        if (error?.code === 4001) declined();
        fail("chain-switch-failed", `the wallet did not change to chain ${wanted}`);
      }
    };

    if ((await current()) !== wanted) {
      let unknown = false;
      try {
        await switchChain();
      } catch (error) {
        if (error?.code === 4001) declined();
        if (error?.code !== 4902) fail("chain-switch-failed", `the wallet did not change to chain ${wanted}`);
        unknown = true;
      }
      if (unknown) {
        if (chainConfig === undefined) {
          fail("chain-not-added", `the wallet does not know chain ${wanted}; add it in the wallet and try again`);
        }
        const entry = walletChainEntry(wanted, chainConfig);
        await attempt(() => ask("wallet_addEthereumChain", [entry]));
        await attempt(switchChain);
      }
    }
    G.requireChain(wanted, await current(), "the wallet");
    return wanted;
  }

  /** All six pinned runtimes, read through the wallet, which is the node that will run the transaction. */
  async function requireWalletDeployment(request) {
    for (const item of G.CONTRACTS) {
      const code = parseHex(await request("eth_getCode", [item.address.toLowerCase(), "latest"]), { label: "code" });
      if (code === "0x" || G.keccakHex(code) !== item.codeHash) {
        fail("wrong-deployment", `the wallet does not see the pinned v${G.PROTOCOL_VERSION} code of ${item.name} on this chain`);
      }
    }
  }

  /** Check the actual calldata, since copied spends carry no separate chain ID or nonce field. */
  async function checkWalletSpend(request, { chainId, ...transaction }) {
    const { accountCalldata } = G.decodeEntryCalldata(transaction.data);
    const selector = accountCalldata.slice(0, 10);
    if (![G.SELECTORS["glaux.spend"], G.SELECTORS["glaux.updateAndSpend"], G.SELECTORS["glaux.pqSpend"]].includes(selector)) return;
    try {
      parseHex(await request("eth_call", [transaction, "latest"]), { label: "spend simulation" });
    } catch (error) {
      if (error?.code === 4001) fail("wallet-declined", "the request was declined in the wallet");
      fail("spend-preflight", "the wallet RPC could not simulate this spend on the selected chain");
    }
  }

  /**
   * Puts the wallet on the chain of the step, checks the GlauxEntry code it sees, asks it to send, then waits for the
   * receipt. A chain outside the recorded testnets needs `allowCustomChain` and all six pinned contracts.
   * @returns { hash, status } with status "success", "reverted" or "pending"
   */
  async function sendWithWallet(provider, step, {
    onSent, sleep = wait, attempts = 60, allowCustomChain = false, chainConfig,
  } = {}) {
    if (typeof provider?.request !== "function") fail("no-wallet", "no browser wallet was found");
    const recorded = G.chainById(step.chainId) !== undefined;
    if (!recorded && allowCustomChain !== true) fail("wrong-chain", `chain ${step.chainId} is not one of the recorded testnets`);
    if (step.spend && step.spend.chainId !== step.chainId) {
      fail("chain-mismatch", "the spend in this transaction is not marked for this chain; build the plan again");
    }
    const request = (method, params = []) => provider.request({ method, params });

    const accounts = await request("eth_requestAccounts");
    if (!Array.isArray(accounts) || accounts.length === 0) fail("no-wallet", "the wallet did not share an account");
    const transaction = G.walletTransaction(step, accounts[0]);
    await ensureWalletChain(provider, step.chainId, { chainConfig, request });
    if (!recorded) await requireWalletDeployment(request);
    else G.requireEntryCode(await request("eth_getCode", [G.ENTRY, "latest"]));
    await checkWalletSpend(request, transaction);
    // The reads above take a while, and a person can change the chain of the wallet in the meantime.
    G.requireChain(step.chainId, parseSafeQuantity(await request("eth_chainId"), "wallet chain ID"), "the wallet");

    const sent = await request("eth_sendTransaction", [transaction]);
    const hash = parseHex(sent, { label: "transaction hash", bytes: 32 });
    onSent?.(hash);
    for (let i = 0; i < attempts; i++) {
      const receipt = await request("eth_getTransactionReceipt", [hash]);
      if (receipt) return { hash, status: receipt.status === "0x1" ? "success" : "reverted" };
      await sleep(3000);
    }
    return { hash, status: "pending" };
  }

  Object.assign(G, { ensureWalletChain, sendWithWallet });
})(globalThis);
