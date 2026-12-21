// SPDX-License-Identifier: MIT
// Sends one planned transaction through an EIP-1193 wallet. The wallet holds the key and asks for confirmation.
// The sender only pays gas: the account accepts the calldata because of the signatures inside it.
(function (root) {
  "use strict";
  const G = (root.GlauxRecovery = root.GlauxRecovery || {});
  const { fail, parseHex, parseSafeQuantity } = G;

  const wait = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

  /**
   * Checks the wallet's chain and the GlauxEntry code it sees, asks it to send, then waits for the receipt.
   * @returns { hash, status } with status "success", "reverted" or "pending"
   */
  async function sendWithWallet(provider, step, { onSent, sleep = wait, attempts = 60 } = {}) {
    if (typeof provider?.request !== "function") fail("no-wallet", "no browser wallet was found");
    if (!G.chainById(step.chainId)) fail("wrong-chain", `chain ${step.chainId} is not one of the recorded testnets`);
    const request = (method, params = []) => provider.request({ method, params });

    const accounts = await request("eth_requestAccounts");
    if (!Array.isArray(accounts) || accounts.length === 0) fail("no-wallet", "the wallet did not share an account");
    G.requireChain(step.chainId, parseSafeQuantity(await request("eth_chainId"), "wallet chain ID"), "the wallet");
    const code = parseHex(await request("eth_getCode", [G.ENTRY, "latest"]), { label: "GlauxEntry code" });
    const pinned = G.CONTRACTS.find((item) => item.role === "Entry").codeHash;
    if (G.keccakHex(code) !== pinned) fail("wrong-entry", "the GlauxEntry code on this chain does not match the v0.6.0 pin");

    const sent = await request("eth_sendTransaction", [G.walletTransaction(step, accounts[0])]);
    const hash = parseHex(sent, { label: "transaction hash", bytes: 32 });
    onSent?.(hash);
    for (let i = 0; i < attempts; i++) {
      const receipt = await request("eth_getTransactionReceipt", [hash]);
      if (receipt) return { hash, status: receipt.status === "0x1" ? "success" : "reverted" };
      await sleep(3000);
    }
    return { hash, status: "pending" };
  }

  Object.assign(G, { sendWithWallet });
})(globalThis);
