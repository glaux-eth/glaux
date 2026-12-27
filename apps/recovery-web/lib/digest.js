// SPDX-License-Identifier: MIT
// What a key signs for a REPLACE or a spend, and the compact bytes that carry the signatures. The same rules as
// src/lib/GlauxDigest.sol and sdk/src/digests.ts. Nothing here signs.
(function (root) {
  "use strict";
  const G = (root.GlauxRecovery = root.GlauxRecovery || {});
  const { fail, concatHex, uintHex, parseHex, keccakHex, keccakText, hexLength } = G;

  const KIND = Object.freeze({ P256_RAW: 1, P256_WEBAUTHN: 2, SECP256K1_RAW: 3, SECP256K1_EIP712: 4 });
  const AD_LEN_MIN = 37;
  const AD_LEN_MAX = 255;
  const CF_LEN_MAX = 1966;

  const TYPE_STRINGS = Object.freeze({
    EIP712Domain: "EIP712Domain(string name,string version,address verifyingContract)",
    GlauxCall: "GlauxCall(address to,uint256 value,uint32 minCallGas,bytes32 dataHash)",
    GlauxSpend: "GlauxSpend(uint256 chainId,uint64 nonce,uint40 validUntil,bytes32 callsHash)",
    GlauxVote: "GlauxVote(bytes32 operationDigest,uint8 voterIndex,bytes32 voterSlotHash)",
    GlauxConfig: "GlauxConfig(uint16 updateNonce,uint8 op,uint8 index,bytes32 subject,bytes32 newSalt)",
    GlauxConfigVote:
      "GlauxConfigVote(uint16 updateNonce,uint8 op,uint8 index,bytes32 subject,bytes32 newSalt,uint8 voterIndex,bytes32 voterSlotHash)",
    GlauxSpendVote:
      "GlauxSpendVote(uint256 chainId,uint64 nonce,uint40 validUntil,bytes32 callsHash,uint8 voterIndex,bytes32 voterSlotHash)",
  });
  const typehash = (name) => keccakText(TYPE_STRINGS[name]);

  // The structs a kind 4 key is asked to sign here.
  const READABLE = ["GlauxConfig", "GlauxConfigVote", "GlauxSpendVote"];
  const fieldsOf = (type) =>
    type
      .slice(type.indexOf("(") + 1, -1)
      .split(",")
      .map((member) => {
        const [memberType, name] = member.split(" ");
        return Object.freeze({ name, type: memberType });
      });

  // ---------------------------------------------------------------- ABI words and envelopes

  const padWord = (hex) => "0x" + hex.slice(2).padStart(64, "0");
  const uintWord = (value, bytes) => padWord(uintHex(value, bytes));
  const addressWord = (value) => padWord(parseHex(value, { label: "address", bytes: 20 }));
  const bytes32 = (value, label = "word") => parseHex(value, { label, bytes: 32 });
  const hashOf = (...parts) => keccakHex(concatHex(...parts));

  /** The EIP-191 version 0 envelope that kinds 1 to 3 sign. */
  const wrap = (account, structHash) =>
    hashOf("0x1900", parseHex(account, { label: "account", bytes: 20 }), bytes32(structHash, "struct hash"));

  /** The domain has no chainId. */
  const domainSeparator = (account) =>
    hashOf(typehash("EIP712Domain"), keccakText("Glaux"), keccakText("1"), addressWord(account));

  const eip712TypedDigest = (account, structHash) =>
    hashOf("0x1901", domainSeparator(account), bytes32(structHash, "struct hash"));

  // ---------------------------------------------------------------- struct hashes

  const callHash = ({ to, value, minCallGas, data }) =>
    hashOf(typehash("GlauxCall"), addressWord(to), uintWord(value, 32), uintWord(minCallGas, 4), keccakHex(data));

  const callsHash = (calls) => hashOf(...calls.map(callHash));

  const configWords = (updateNonce, op, index, subject, newSalt) => [
    uintWord(updateNonce, 2),
    uintWord(op, 1),
    uintWord(index, 1),
    bytes32(subject, "subject"),
    bytes32(newSalt, "new salt"),
  ];
  const spendWords = (chainId, nonce, validUntil, calls) => [
    uintWord(chainId, 32),
    uintWord(nonce, 8),
    uintWord(validUntil, 5),
    bytes32(calls, "calls hash"),
  ];
  const voterWords = (voterIndex, voterSlotHash) => [uintWord(voterIndex, 1), bytes32(voterSlotHash, "slot hash")];

  const configStructHash = (...fields) => hashOf(typehash("GlauxConfig"), ...configWords(...fields));
  const configDigest = (account, ...fields) => wrap(account, configStructHash(...fields));
  const spendStructHash = (...fields) => hashOf(typehash("GlauxSpend"), ...spendWords(...fields));
  const spendDigest = (account, ...fields) => wrap(account, spendStructHash(...fields));
  const voteStructHash = (operationDigest, voterIndex, voterSlotHash) =>
    hashOf(typehash("GlauxVote"), bytes32(operationDigest, "operation digest"), ...voterWords(voterIndex, voterSlotHash));

  // ---------------------------------------------------------------- ballots

  /** An operation put to two current keys, in both forms they may sign. */
  const ballot = (account, digest, voteType, words) =>
    Object.freeze({ account, digest, voteTypehash: typehash(voteType), voteFields: concatHex(...words) });

  const configBallot = (account, ...fields) =>
    ballot(account, configDigest(account, ...fields), "GlauxConfigVote", configWords(...fields));

  const spendBallot = (account, ...fields) =>
    ballot(account, spendDigest(account, ...fields), "GlauxSpendVote", spendWords(...fields));

  function requireKind(kind) {
    if (!Object.values(KIND).includes(kind)) fail("bad-encoding", `unknown key kind ${kind}`);
    return kind;
  }

  /** The 32 bytes that the current key of `kind` signs to vote. For kind 2 it is the WebAuthn challenge. */
  function voterSigningHash(item, kind, voterIndex, voterSlotHash) {
    if (requireKind(kind) === KIND.SECP256K1_EIP712) {
      const structHash = hashOf(item.voteTypehash, item.voteFields, ...voterWords(voterIndex, voterSlotHash));
      return eip712TypedDigest(item.account, structHash);
    }
    return wrap(item.account, voteStructHash(item.digest, voterIndex, voterSlotHash));
  }

  /** The 32 bytes that the new key of a REPLACE signs to prove that it exists. */
  const proofSigningHash = (account, kind, structHash) =>
    requireKind(kind) === KIND.SECP256K1_EIP712 ? eip712TypedDigest(account, structHash) : wrap(account, structHash);

  /** Strict unsigned integer parser for EIP-712 `uintN` members: decimal or 0x hex, no empty string or overflow. */
  function typedUint(value, bits, name) {
    if (typeof value === "boolean" || value === null || value === undefined || value === "") {
      fail("bad-number", `${name}: expected an integer`);
    }
    if (typeof value === "string" && !/^(?:0|[1-9][0-9]*|0x[0-9a-fA-F]+)$/.test(value)) {
      fail("bad-number", `${name}: expected an integer`);
    }
    if (typeof value === "number" && !Number.isSafeInteger(value)) {
      fail("bad-number", `${name}: expected a safe integer`);
    }
    if (typeof value !== "string" && typeof value !== "number" && typeof value !== "bigint") {
      fail("bad-number", `${name}: expected an integer`);
    }
    const n = BigInt(value);
    if (n < 0n || n >= 1n << BigInt(bits)) fail("out-of-range", `${name}: does not fit in uint${bits}`);
    return n.toString(10);
  }

  /**
   * The eth_signTypedData_v4 payload, written as sdk/src/digests.ts writes it: lowercase hex for bytes and addresses,
   * decimal text for integers.
   */
  function buildEip712TypedData(account, { primaryType, message } = {}) {
    if (!READABLE.includes(primaryType)) fail("bad-encoding", "not a struct this app asks a wallet to sign");
    if (!G.isObject(message)) fail("bad-encoding", "message: expected an object");
    const fields = fieldsOf(TYPE_STRINGS[primaryType]);
    const values = {};
    for (const { name, type } of fields) {
      values[name] = type === "bytes32" ? bytes32(message[name], name) : typedUint(message[name], Number(type.slice(4)), name);
    }
    if (primaryType === "GlauxConfig" || primaryType === "GlauxConfigVote") {
      const { REPLACE, ADD, REMOVE } = G.OP;
      const allowed = primaryType === "GlauxConfig" ? [REPLACE, ADD] : [REPLACE, ADD, REMOVE];
      if (!allowed.includes(Number(values.op))) fail("bad-encoding", `${primaryType}: unsupported operation`);
    }
    return {
      domain: { name: "Glaux", version: "1", verifyingContract: parseHex(account, { label: "account", bytes: 20 }) },
      types: { EIP712Domain: fieldsOf(TYPE_STRINGS.EIP712Domain), [primaryType]: fields },
      primaryType,
      message: values,
    };
  }

  const BASE64URL = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

  /** 32 bytes as 43 base64url characters without padding. */
  function webAuthnChallengeBase64Url(digest) {
    const value = BigInt(bytes32(digest, "digest"));
    let out = "";
    for (let i = 0; i < 42; i++) out += BASE64URL[Number((value >> BigInt(250 - 6 * i)) & 63n)];
    return out + BASE64URL[Number((value << 2n) & 63n)];
  }

  const webAuthnClientDataPrefix = (digest) =>
    G.utf8(`{"type":"webauthn.get","challenge":"${webAuthnChallengeBase64Url(digest)}",`);

  function buildClientDataJson(digest, fields) {
    const opaque = typeof fields === "string" ? G.hexToBytes(fields, { label: "client data fields", maxBytes: CF_LEN_MAX }) : fields;
    if (!(opaque instanceof Uint8Array) || opaque.length > CF_LEN_MAX) {
      fail("bad-length", `client data fields: expected at most ${CF_LEN_MAX} bytes`);
    }
    const prefix = webAuthnClientDataPrefix(digest);
    const json = new Uint8Array(prefix.length + opaque.length + 1);
    json.set(prefix);
    json.set(opaque, prefix.length);
    json[json.length - 1] = 0x7d;
    return json;
  }

  // ---------------------------------------------------------------- compact encoders (see the readers in codec.js)

  const keyHex = ({ kind, key }) => concatHex(uintHex(kind, 1), key);

  /** `keys` are the two signing keys, at positions i0 < i1. The other seats show their slot hash only. */
  function encodeOpening({ n, i0, i1, slotHashes, keys, x }) {
    const header = uintHex((n === 4 ? 0x10 : 0) | (i1 << 2) | i0, 1);
    const seats = slotHashes.slice(0, n).map((hash, j) => (j === i0 ? keyHex(keys[0]) : j === i1 ? keyHex(keys[1]) : hash));
    return concatHex(header, ...seats, x);
  }

  function encodeCalls(calls) {
    const items = Array.from(G.readArray(calls, "calls", 255), (call) => {
      if (!G.isObject(call)) fail("bad-encoding", "call: expected an object");
      const { to, value, minCallGas, data } = call;
      const target = G.parseAddress(to, "call target");
      const payload = parseHex(data, { label: "call data" });
      const wei = BigInt(typedUint(value, 256, "call value"));
      const gas = typedUint(minCallGas, 32, "call minimum gas");
      if (gas === "0") fail("out-of-range", "call minimum gas must be positive");
      let digits = wei.toString(16);
      if (digits.length % 2) digits = "0" + digits;
      const amount = wei === 0n ? "0x" : "0x" + digits;
      return concatHex(target, uintHex(hexLength(amount), 1), amount, uintHex(gas, 4), uintHex(hexLength(payload), 3), payload);
    });
    return concatHex(uintHex(calls.length, 1), ...items);
  }

  /** A REPLACE, ADD or REMOVE block. Only REPLACE and ADD carry a key and proof. */
  function encodeUpdateBlock({ opening, signatures, op, index, pqRoot, oldSalt, newSalt, newKey, proof }) {
    const change = concatHex(uintHex(op, 1), uintHex(index, 1), pqRoot, oldSalt, newSalt);
    const prefix = concatHex(encodeOpening(opening), ...signatures, change);
    return op === G.OP.REMOVE ? prefix : concatHex(prefix, keyHex(newKey), proof);
  }

  const encodeSpendCalldata = ({ validUntil, opening, signatures, calls }) =>
    concatHex(G.SELECTORS["glaux.spend"], uintHex(validUntil, 5), encodeOpening(opening), ...signatures, encodeCalls(calls));

  Object.assign(G, {
    KIND,
    AD_LEN_MIN,
    AD_LEN_MAX,
    CF_LEN_MAX,
    TYPE_STRINGS,
    wrap,
    domainSeparator,
    eip712TypedDigest,
    callHash,
    callsHash,
    configStructHash,
    configDigest,
    configBallot,
    spendStructHash,
    spendDigest,
    spendBallot,
    voterSigningHash,
    proofSigningHash,
    buildEip712TypedData,
    webAuthnChallengeBase64Url,
    webAuthnClientDataPrefix,
    buildClientDataJson,
    encodeOpening,
    encodeCalls,
    encodeUpdateBlock,
    encodeSpendCalldata,
  });
})(globalThis);
