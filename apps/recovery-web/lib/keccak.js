// SPDX-License-Identifier: MIT
// keccak-256 with the original Keccak padding (0x01), as the EVM uses it. No dependencies.
(function (root) {
  "use strict";
  const G = (root.GlauxRecovery = root.GlauxRecovery || {});

  const MASK64 = (1n << 64n) - 1n;
  const RATE = 136;

  // Lane order, rotation offsets and round constants, generated from the definition of Keccak-f[1600].
  const PI = [];
  const ROTATION = [];
  const IOTA = [];
  for (let round = 0, lfsr = 1n, x = 1, y = 0; round < 24; round++) {
    [x, y] = [y, (2 * x + 3 * y) % 5];
    PI.push(5 * y + x);
    ROTATION.push(BigInt((((round + 1) * (round + 2)) / 2) % 64));
    let constant = 0n;
    for (let j = 0; j < 7; j++) {
      lfsr = ((lfsr << 1n) ^ ((lfsr >> 7n) * 0x71n)) % 256n;
      if (lfsr & 2n) constant ^= 1n << ((1n << BigInt(j)) - 1n);
    }
    IOTA.push(constant);
  }

  const rotl = (value, bits) => ((value << bits) | (value >> (64n - bits))) & MASK64;

  function permute(s) {
    const c = new Array(5);
    for (let round = 0; round < 24; round++) {
      for (let x = 0; x < 5; x++) c[x] = s[x] ^ s[x + 5] ^ s[x + 10] ^ s[x + 15] ^ s[x + 20];
      for (let x = 0; x < 5; x++) {
        const d = c[(x + 4) % 5] ^ rotl(c[(x + 1) % 5], 1n);
        for (let y = 0; y < 25; y += 5) s[x + y] ^= d;
      }
      let last = s[1];
      for (let t = 0; t < 24; t++) {
        const current = s[PI[t]];
        s[PI[t]] = rotl(last, ROTATION[t]);
        last = current;
      }
      for (let y = 0; y < 25; y += 5) {
        for (let x = 0; x < 5; x++) c[x] = s[y + x];
        for (let x = 0; x < 5; x++) s[y + x] = c[x] ^ (~c[(x + 1) % 5] & c[(x + 2) % 5]);
      }
      s[0] ^= IOTA[round];
    }
  }

  /** keccak-256 of a Uint8Array, as a Uint8Array of 32 bytes. */
  function keccak256(input) {
    if (!(input instanceof Uint8Array)) throw new TypeError("keccak256 expects a Uint8Array");
    const padded = new Uint8Array((Math.floor(input.length / RATE) + 1) * RATE);
    padded.set(input);
    padded[input.length] ^= 0x01;
    padded[padded.length - 1] ^= 0x80;
    const view = new DataView(padded.buffer);
    const state = new Array(25).fill(0n);
    for (let block = 0; block < padded.length; block += RATE) {
      for (let lane = 0; lane < RATE / 8; lane++) state[lane] ^= view.getBigUint64(block + lane * 8, true);
      permute(state);
    }
    const out = new Uint8Array(32);
    const outView = new DataView(out.buffer);
    for (let lane = 0; lane < 4; lane++) outView.setBigUint64(lane * 8, state[lane], true);
    return out;
  }

  Object.assign(G, { keccak256 });
})(globalThis);
