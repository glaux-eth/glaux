// SPDX-License-Identifier: MIT
// Strict parsing of everything a person or an RPC node can hand to this app.
(function (root) {
  "use strict";
  const G = (root.GlauxRecovery = root.GlauxRecovery || {});

  /** Refused input. `code` is stable; `message` is written for the person at the keyboard. */
  class InputError extends Error {
    constructor(code, message) {
      super(message);
      this.name = "InputError";
      this.code = code;
    }
  }

  const fail = (code, message) => {
    throw new InputError(code, message);
  };

  const encoder = new TextEncoder();
  const utf8 = (text) => encoder.encode(text);

  const BYTE_HEX = Array.from({ length: 256 }, (_, i) => i.toString(16).padStart(2, "0"));

  function bytesToHex(bytes) {
    const parts = new Array(bytes.length);
    for (let i = 0; i < bytes.length; i++) parts[i] = BYTE_HEX[bytes[i]];
    return "0x" + parts.join("");
  }

  /**
   * Checks 0x-prefixed, whole-byte hex and returns it in lowercase. Nothing is trimmed, padded or guessed.
   * `bytes` pins an exact length; `minBytes` and `maxBytes` bound it.
   */
  function parseHex(value, { label = "value", bytes, minBytes = 0, maxBytes = G.MAX_CALLDATA_BYTES } = {}) {
    if (typeof value !== "string") fail("not-hex", `${label}: expected a 0x-prefixed hex string`);
    if (!value.startsWith("0x")) fail("not-hex", `${label}: must start with 0x`);
    // Size first, so an oversized paste never reaches the regular expression.
    if (bytes === undefined && value.length > 2 + 2 * maxBytes) {
      fail("too-long", `${label}: longer than the ${maxBytes}-byte limit`);
    }
    if (bytes !== undefined && value.length !== 2 + 2 * bytes) {
      fail("bad-length", `${label}: expected exactly ${bytes} bytes of hex`);
    }
    if (value.length % 2 !== 0) fail("odd-hex", `${label}: odd number of hex digits`);
    if (/[^0-9a-fA-F]/.test(value.slice(2))) fail("not-hex", `${label}: contains characters that are not hex digits`);
    if ((value.length - 2) / 2 < minBytes) fail("too-short", `${label}: shorter than ${minBytes} bytes`);
    return value.toLowerCase();
  }

  function hexToBytes(value, options) {
    const hex = parseHex(value, options);
    const out = new Uint8Array((hex.length - 2) / 2);
    for (let i = 0; i < out.length; i++) out[i] = parseInt(hex.slice(2 + 2 * i, 4 + 2 * i), 16);
    return out;
  }

  /** keccak-256 of a hex string, as hex. */
  const keccakHex = (hex) => bytesToHex(G.keccak256(hexToBytes(hex, { maxBytes: Infinity })));
  const keccakText = (text) => bytesToHex(G.keccak256(utf8(text)));

  const concatHex = (...parts) => "0x" + parts.map((part) => part.slice(2)).join("");
  const hexLength = (hex) => (hex.length - 2) / 2;

  /** Big-endian unsigned integer in a fixed number of bytes. */
  function uintHex(value, bytes) {
    const n = BigInt(value);
    if (n < 0n || n >= 1n << BigInt(8 * bytes)) fail("out-of-range", `${value} does not fit in ${bytes} bytes`);
    return "0x" + n.toString(16).padStart(2 * bytes, "0");
  }

  /** EIP-55 form of a 20-byte hex address. */
  function checksumAddress(address) {
    const lower = parseHex(address, { label: "address", bytes: 20 }).slice(2);
    const digest = keccakText(lower).slice(2);
    let out = "0x";
    for (let i = 0; i < 40; i++) out += parseInt(digest[i], 16) >= 8 ? lower[i].toUpperCase() : lower[i];
    return out;
  }

  /** Accepts all-lowercase or a valid EIP-55 checksum; returns lowercase. */
  function parseAddress(value, label = "address") {
    const lower = parseHex(value, { label, bytes: 20 });
    if (value !== lower && value !== checksumAddress(lower)) {
      fail("bad-checksum", `${label}: the EIP-55 checksum does not match; check for a typing error`);
    }
    return lower;
  }

  /** A JSON-RPC quantity (no leading zeros) as BigInt. */
  function parseQuantity(value, label = "quantity") {
    if (typeof value !== "string" || !/^0x(?:0|[1-9a-fA-F][0-9a-fA-F]{0,63})$/.test(value)) {
      fail("bad-quantity", `${label}: not a JSON-RPC quantity`);
    }
    return BigInt(value);
  }

  /** A JSON-RPC quantity that must also be an exact JavaScript integer. */
  function parseSafeQuantity(value, label = "quantity") {
    const n = parseQuantity(value, label);
    if (n > BigInt(Number.MAX_SAFE_INTEGER)) fail("bad-quantity", `${label}: too large`);
    return Number(n);
  }

  /** A plain decimal integer typed by a person. */
  function parseDecimal(value, label = "number", { min = 0, max = Number.MAX_SAFE_INTEGER } = {}) {
    const text = typeof value === "number" ? String(value) : value;
    if (typeof text !== "string" || !/^(?:0|[1-9][0-9]{0,15})$/.test(text)) {
      fail("bad-number", `${label}: expected a whole decimal number`);
    }
    const n = Number(text);
    if (!Number.isSafeInteger(n) || n < min || n > max) fail("out-of-range", `${label}: must be from ${min} to ${max}`);
    return n;
  }

  // The same two hosts as the connect-src rule in index.html.
  const LOOPBACK = new Set(["localhost", "127.0.0.1"]);

  /** https anywhere, http on loopback only, and never a username or password inside the URL. */
  function parseRpcUrl(value) {
    if (typeof value !== "string" || value.length === 0 || value.length > 2048 || /\s/.test(value)) {
      fail("bad-url", "RPC URL: missing, too long or contains spaces");
    }
    let url;
    try {
      url = new URL(value);
    } catch {
      return fail("bad-url", "RPC URL: not a valid URL");
    }
    if (url.username || url.password) fail("bad-url", "RPC URL: credentials inside the URL are refused");
    const allowed = url.protocol === "https:" || (url.protocol === "http:" && LOOPBACK.has(url.hostname));
    if (!allowed) fail("bad-url", "RPC URL: must use https (http is allowed for localhost only)");
    url.hash = "";
    return url.href;
  }

  // Providers put access keys in the path, in the query and sometimes in a label of the host name.
  const REDACTED = "redacted";
  const looksLikeKey = (label) => {
    const { length } = label.replace(/-/g, "");
    return length >= 24 || (length >= 16 && /\d/.test(label));
  };

  /** The part of an RPC URL that may be shown and exported. A URL that parseRpcUrl refuses is refused here too. */
  function redactRpcUrl(value) {
    const url = new URL(parseRpcUrl(value));
    const host = url.hostname.split(".").map((label) => (looksLikeKey(label) ? REDACTED : label));
    const port = url.port ? `:${url.port}` : "";
    const rest = url.pathname !== "/" || url.search ? `/${REDACTED}` : "";
    return `${url.protocol}//${host.join(".")}${port}${rest}`;
  }

  /** Checks the original keys because JSON.parse silently retains only the last occurrence. */
  function requireUniqueJsonKeys(text, label) {
    const stack = [];
    let name;
    for (const [token] of text.matchAll(/"[^"\\]*(?:\\.[^"\\]*)*"|[{}\[\]:]/gs)) {
      if (token === "{") stack.push(new Set());
      else if (token === "[") stack.push(null);
      else if (token === "}" || token === "]") stack.pop();
      else if (token === ":") {
        const key = JSON.parse(name);
        const keys = stack.at(-1);
        if (key === "__proto__" || key === "constructor" || key === "prototype" || keys.has(key)) {
          fail("bad-json", `${label}: duplicate or forbidden object key`);
        }
        keys.add(key);
      } else {
        name = token;
      }
      if (stack.length > 64) fail("bad-json", `${label}: nested too deeply`);
    }
  }

  /** JSON text with a size cap. */
  function parseJson(text, label = "JSON", maxChars = G.MAX_JSON_CHARS) {
    if (typeof text !== "string" || text.trim() === "") fail("bad-json", `${label}: nothing to read`);
    if (text.length > maxChars) fail("too-long", `${label}: longer than the ${maxChars}-character limit`);
    let value;
    try {
      value = JSON.parse(text);
    } catch {
      fail("bad-json", `${label}: not valid JSON`);
    }
    requireUniqueJsonKeys(text, label);
    return value;
  }

  /** JSON text with a size cap, returned as a plain object. */
  function parseJsonObject(text, label = "JSON", maxChars = G.MAX_JSON_CHARS) {
    const value = parseJson(text, label, maxChars);
    if (!isObject(value)) fail("bad-json", `${label}: expected a JSON object`);
    return value;
  }

  const isObject = (value) => typeof value === "object" && value !== null && !Array.isArray(value);

  /** Refuses a missing required key and any key that is not listed. */
  function checkKeys(object, label, required, optional = []) {
    if (!isObject(object)) fail("bad-json", `${label}: expected a JSON object`);
    for (const key of required) if (!Object.hasOwn(object, key)) fail("missing-field", `${label}: missing "${key}"`);
    const known = new Set([...required, ...optional]);
    for (const key of Object.keys(object)) {
      if (!known.has(key)) fail("unknown-field", `${label}: unknown field ${JSON.stringify(key.slice(0, 64))}`);
    }
  }

  Object.assign(G, {
    MAX_CALLDATA_BYTES: 131072,
    MAX_JSON_CHARS: 4 * 1024 * 1024,
    InputError,
    fail,
    utf8,
    bytesToHex,
    hexToBytes,
    parseHex,
    keccakHex,
    keccakText,
    concatHex,
    hexLength,
    uintHex,
    checksumAddress,
    parseAddress,
    parseQuantity,
    parseSafeQuantity,
    parseDecimal,
    parseRpcUrl,
    redactRpcUrl,
    parseJson,
    parseJsonObject,
    isObject,
    checkKeys,
  });
})(globalThis);
