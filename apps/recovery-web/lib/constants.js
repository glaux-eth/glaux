// SPDX-License-Identifier: MIT
// The glaux v0.6.0 testnet deployment and wire constants. The test suite compares every value here with
// deploy/, sdk/ and src/ in this repository.
(function (root) {
  "use strict";
  const G = (root.GlauxRecovery = root.GlauxRecovery || {});

  const PROTOCOL_VERSION = "0.6.0";
  const NICK = "0x4e59b44847b379578588920ca78fbf26c0b4956c";
  const ENTRYPOINT_V07 = "0x0000000071727de22e5e9d8baf0edac6f37da032";
  const INIT_HASH = "0xbd6395082d01ccc117201e039861fec195ca8abc740682d61df84285839a6ce6";
  const ZERO32 = "0x" + "00".repeat(32);
  const ZERO_ADDRESS = "0x" + "00".repeat(20);
  const EMPTY_CODE_HASH = "0xc5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470";

  // Same addresses and runtime code hashes on all four chains.
  const CONTRACTS = [
    {
      role: "F",
      name: "P256Verifier",
      purpose: "P-256 fallback verifier",
      address: "0xA8Aa7d6525aB427D1A4a51cE2a4b2ad7D97d6EF3",
      codeHash: "0x861fcab33b8882c3e9d109fdeaf29d2c8b62a06079561b1c0b106c1ce04575f4",
    },
    {
      role: "V",
      name: "GlauxSlhVerifier",
      purpose: "SLH-DSA verifier",
      address: "0x8E54Ce06A80620061bf0c54251F5F888b800CAf9",
      codeHash: "0xe12f569992d5fe0c2c122e12f661ee1af45c14df882f3c4f37258f42b4207039",
    },
    {
      role: "C",
      name: "GlauxChecks",
      purpose: "signature and change checks",
      address: "0xD09dfd9DAEF8A1c6b89b54c759351913917D3a2d",
      codeHash: "0xb08ebf8c79fb1ce79dd4013face5b96bc148674ab6a6b3a09df7d916bb5ec351",
    },
    {
      role: "R",
      name: "GlauxCold",
      purpose: "less-used account paths",
      address: "0x3b7A0Ba150d21F5081Ad382E325D26a9536882da",
      codeHash: "0x52d43c7c23cb019b86bef9188ba50fcb8cdc098f630e9a5214e6647b273a4cba",
    },
    {
      role: "I",
      name: "GlauxAccount",
      purpose: "account implementation behind every clone",
      address: "0x91cc8B13A3860F6b35DDb2E6860825E833b0dC06",
      codeHash: "0x7364195c6178a99525a138d906bbf7b0b4d26da643dd40de376b0a082d5193ad",
    },
    {
      role: "Entry",
      name: "GlauxEntry",
      purpose: "deploys an account if needed, then forwards calldata",
      address: "0x1338667649bBfb818ee6d9F938CF34C3f722b79f",
      codeHash: "0x21be2ac762724605878b58a633263d6a82656e4e6b310c70b08dd41fc37233a7",
    },
  ].map(Object.freeze);

  const contract = (role) => CONTRACTS.find((item) => item.role === role);
  const IMPLEMENTATION = contract("I").address.toLowerCase();
  const ENTRY = contract("Entry").address.toLowerCase();

  // Accounts behind these implementations exist on testnets. This app labels them and reads no further.
  const OLDER_IMPLEMENTATIONS = {
    "0x00f477c6169b84121a27a1e79c17ba127f370576": "v0.5.0",
    "0x196fea1ab1653a28e51f38ce4cc0d2eabc3b9689": "v0.4.0",
    "0x30c249e6bff8bde41599f3510227ce45d6182345": "a v0.6.0 draft",
    "0x1a999ba7d65eb904f8ff6769dbab16c02bcb27b7": "a version before v0.4.0",
  };

  // firstBlock is the block that deployed the v0.6.0 account implementation: no v0.6.0 account log is older.
  const CHAINS = [
    {
      id: 11155111,
      key: "ethereum-sepolia",
      name: "Ethereum Sepolia",
      rpc: "https://ethereum-sepolia-rpc.publicnode.com",
      firstBlock: 12355425,
    },
    {
      id: 421614,
      key: "arbitrum-sepolia",
      name: "Arbitrum Sepolia",
      rpc: "https://sepolia-rollup.arbitrum.io/rpc",
      firstBlock: 338411493,
    },
    { id: 84532, key: "base-sepolia", name: "Base Sepolia", rpc: "https://sepolia.base.org", firstBlock: 72901668 },
    { id: 11155420, key: "op-sepolia", name: "OP Sepolia", rpc: "https://sepolia.optimism.io", firstBlock: 52850126 },
  ].map(Object.freeze);

  const chainById = (id) => CHAINS.find((chain) => chain.id === id);
  const chainName = (id) => chainById(id)?.name ?? `chain ${id}`;

  /** The chain a person chose: a recorded testnet by its key, or any other EVM chain by the ID they typed. */
  function resolveChainId(key, typed) {
    const recorded = CHAINS.find((chain) => chain.key === key);
    return recorded ? recorded.id : G.parseDecimal(typed, "chain ID", { min: 1 });
  }

  // Storage slots of an account, as in src/lib/GlauxConstants.sol. Each is keccak-256 of its name, minus one.
  const STATE_SLOT = "0x3550438b409726a1b544ab7c4b3cea9bb069be6d895c0315fa8c17f793549052";
  const PQ_ROOT_SLOT = "0x990adddccb028b885bf2ceddbae5dccd5734778017110bafa2e908185cadb6fb";
  const accountSlot = (name) => G.uintHex(BigInt(G.keccakText("glaux.account." + name)) - 1n, 32);
  const MODULE_SLOT = accountSlot("module");
  const MODULE_HASH_SLOT = accountSlot("moduleHash");
  const INIT_POLICY_SLOT = accountSlot("initPolicy");

  // The first four bytes of account calldata. Each is keccak-256 of the ASCII name on the left.
  const SELECTORS = {
    "glaux.initialize": "0x3da5981f",
    "glaux.spend": "0xd8e7e184",
    "glaux.updateAndSpend": "0xd1f6a4a3",
    "glaux.config": "0x7cee514a",
    "glaux.publishConfig": "0xe8fc1398",
    "glaux.pqCert": "0x34ac886c",
    "glaux.migra": "0x74e58e5c",
    "glaux.pqSpend": "0xa9041f7f",
    "glaux.pqSetModule": "0x9fc03d74",
    "glaux.execute4337WithCallGas": "0x6249eb4f",
    "glaux.upgrade": "0x0a802238",
  };

  const VIEWS = {
    "state()": "0xc19d93fb",
    "module()": "0xb86d5298",
    "initHash()": "0xbce633c5",
    "pqRoot()": "0x229de4cf",
    "isPqMode()": "0xe5a63915",
  };

  const ERRORS = {
    "BadState()": "0x8523b62a",
    "BadEncoding()": "0xb04d6d52",
    "BadConfig()": "0x07cc321c",
    "BadAuth()": "0xd386ef3e",
    "Expired()": "0x203d82d8",
    "Overflow()": "0x35278d12",
    "Duplicate()": "0x1b29ea74",
    "NoModule()": "0xf9505712",
  };

  // topic0 is computed from the signature. `words` is the exact length of the log data in 32-byte words.
  const EVENTS = [
    { name: "Configured", signature: "Configured(uint8,bytes32[4],uint32,bytes32[4],bytes32)", words: 11 },
    { name: "KeyChanged", signature: "KeyChanged(uint16,uint8,uint8,bytes32,bytes32)", words: 5 },
    { name: "PqChanged", signature: "PqChanged(uint32,bytes32[4])", words: 5 },
    { name: "Migrated", signature: "Migrated(address,bytes32,bytes32)", words: 3 },
    { name: "ModuleChanged", signature: "ModuleChanged(uint32,address,bytes32,bytes32)", words: 4 },
    { name: "Upgraded", signature: "Upgraded(uint32,address,bytes32)", words: 3 },
  ].map((event) => Object.freeze({ ...event, topic: G.keccakText(event.signature) }));

  // The only event with an indexed field: the slot hash is the second topic and there is no data. It names a key that
  // the account installed, and nothing else. The scanner does not need it; the multichain planner reads it.
  const DISCOVER = Object.freeze({ name: "Discover", topic: G.keccakText("Discover(bytes32)") });

  const nameOf = (table, value) => Object.keys(table).find((name) => table[name] === value);

  Object.assign(G, {
    PROTOCOL_VERSION,
    NICK,
    ENTRYPOINT_V07,
    INIT_HASH,
    ZERO32,
    ZERO_ADDRESS,
    EMPTY_CODE_HASH,
    CONTRACTS: Object.freeze(CONTRACTS),
    IMPLEMENTATION,
    ENTRY,
    OLDER_IMPLEMENTATIONS: Object.freeze(OLDER_IMPLEMENTATIONS),
    CHAINS: Object.freeze(CHAINS),
    chainById,
    chainName,
    resolveChainId,
    STATE_SLOT,
    PQ_ROOT_SLOT,
    MODULE_SLOT,
    MODULE_HASH_SLOT,
    INIT_POLICY_SLOT,
    SELECTORS: Object.freeze(SELECTORS),
    VIEWS: Object.freeze(VIEWS),
    ERRORS: Object.freeze(ERRORS),
    EVENTS: Object.freeze(EVENTS),
    DISCOVER,
    selectorName: (selector) => nameOf(SELECTORS, selector),
    errorName: (selector) => nameOf(ERRORS, selector),
  });
})(globalThis);
