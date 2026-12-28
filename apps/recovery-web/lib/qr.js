// SPDX-License-Identifier: MIT
// QR Model 2, byte mode, error correction M, versions 1 to 25.
(function (root) {
  "use strict";
  const G = (root.GlauxRecovery = root.GlauxRecovery || {});
  // Error-correction codewords per block and block count, indexed by version.
  const ECC = [0, 10, 16, 26, 18, 24, 16, 18, 22, 22, 26, 30, 22, 22, 24, 24, 28, 28, 26, 26, 26, 26, 28, 28, 28, 28];
  const BLOCKS = [0, 1, 1, 1, 2, 2, 4, 4, 4, 5, 5, 5, 8, 9, 9, 10, 10, 11, 13, 14, 16, 17, 17, 18, 20, 21];

  function totalWords(version) {
    let modules = (16 * version + 128) * version + 64;
    if (version >= 2) {
      const align = Math.floor(version / 7) + 2;
      modules -= (25 * align - 10) * align - 55;
    }
    if (version >= 7) modules -= 36;
    return Math.floor(modules / 8);
  }

  const dataWords = (version) => totalWords(version) - ECC[version] * BLOCKS[version];
  const countBits = (version) => version < 10 ? 8 : 16;

  function dataCodewords(bytes, version) {
    const data = new Uint8Array(dataWords(version));
    let offset = 0;
    function write(value, bits) {
      for (let bit = bits - 1; bit >= 0; bit--, offset++) {
        data[offset >> 3] |= (value >> bit & 1) << (7 - offset % 8);
      }
    }
    write(4, 4);
    write(bytes.length, countBits(version));
    for (const byte of bytes) write(byte, 8);
    write(0, Math.min(4, data.length * 8 - offset));
    for (let i = Math.ceil(offset / 8), pad = 0xec; i < data.length; i++, pad ^= 0xec ^ 0x11) data[i] = pad;
    return data;
  }

  /** GF(256), polynomial x^8 + x^4 + x^3 + x^2 + 1. */
  function multiply(a, b) {
    let result = 0;
    for (; b; b >>= 1) {
      if (b & 1) result ^= a;
      a = a << 1 ^ ((a & 0x80) ? 0x11d : 0);
    }
    return result;
  }

  function rsGenerator(degree) {
    const divisor = new Uint8Array(degree);
    divisor[degree - 1] = 1;
    let power = 1;
    for (let i = 0; i < degree; i++) {
      for (let j = 0; j < degree; j++) divisor[j] = multiply(divisor[j], power) ^ (divisor[j + 1] ?? 0);
      power = multiply(power, 2);
    }
    return divisor;
  }

  function rsRemainder(data, divisor) {
    const result = new Uint8Array(divisor.length);
    for (const byte of data) {
      const factor = byte ^ result[0];
      result.copyWithin(0, 1);
      result[result.length - 1] = 0;
      for (let i = 0; i < result.length; i++) result[i] ^= multiply(divisor[i], factor);
    }
    return result;
  }

  function interleave(data, version) {
    const count = BLOCKS[version];
    const shortLength = Math.floor(data.length / count);
    const shortCount = count - data.length % count;
    const divisor = rsGenerator(ECC[version]);
    let offset = 0;
    const blocks = Array.from({ length: count }, (_, i) => {
      const length = shortLength + Number(i >= shortCount);
      const block = data.subarray(offset, offset + length);
      offset += length;
      return block;
    });
    const output = [];
    for (let i = 0; i <= shortLength; i++) for (const block of blocks) if (i < block.length) output.push(block[i]);
    const parity = blocks.map((block) => rsRemainder(block, divisor));
    for (let i = 0; i < divisor.length; i++) for (const block of parity) output.push(block[i]);
    return output;
  }

  function alignmentPositions(version, size) {
    if (version === 1) return [];
    const count = Math.floor(version / 7) + 2;
    const step = Math.floor((4 * version + 2 * count + 1) / (2 * count - 2)) * 2;
    return [6, ...Array.from({ length: count - 1 }, (_, i) => size - 7 - (count - 2 - i) * step)];
  }

  function bch(value, bits, polynomial) {
    let rem = value;
    for (let i = 0; i < bits; i++) rem = rem << 1 ^ ((rem >> (bits - 1)) * polynomial);
    return value << bits | rem;
  }

  const bit = (value, i) => value >> i & 1;

  function putFormat(matrix, mask, put) {
    const size = matrix.length;
    const bits = bch(mask, 10, 0x537) ^ 0x5412; // The level-M indicator is 00.
    for (let i = 0; i <= 5; i++) put(8, i, bit(bits, i));
    put(8, 7, bit(bits, 6));
    put(8, 8, bit(bits, 7));
    put(7, 8, bit(bits, 8));
    for (let i = 9; i < 15; i++) put(14 - i, 8, bit(bits, i));
    for (let i = 0; i < 8; i++) put(size - 1 - i, 8, bit(bits, i));
    for (let i = 8; i < 15; i++) put(8, size - 15 + i, bit(bits, i));
    put(8, size - 8, 1);
  }

  function placePatterns(matrix, reserved, version) {
    const size = matrix.length;
    function put(x, y, value) {
      matrix[y][x] = value;
      reserved[y][x] = 1;
    }

    for (let i = 0; i < size; i++) {
      put(6, i, 1 - i % 2);
      put(i, 6, 1 - i % 2);
    }
    function square(x, y, radius, dark) {
      for (let dy = -radius; dy <= radius; dy++) {
        for (let dx = -radius; dx <= radius; dx++) {
          const a = x + dx, b = y + dy;
          if (a >= 0 && b >= 0 && a < size && b < size) {
            put(a, b, Number(dark(Math.max(Math.abs(dx), Math.abs(dy)))));
          }
        }
      }
    }

    for (const [x, y] of [[3, 3], [size - 4, 3], [3, size - 4]]) square(x, y, 4, (d) => d !== 2 && d !== 4);
    const positions = alignmentPositions(version, size);
    const last = positions.at(-1);
    for (const x of positions) {
      for (const y of positions) {
        if ((x === 6 && (y === 6 || y === last)) || (x === last && y === 6)) continue;
        square(x, y, 2, (d) => d !== 1);
      }
    }
    putFormat(matrix, 0, put);
    if (version >= 7) {
      const bits = bch(version, 12, 0x1f25);
      for (let i = 0; i < 18; i++) {
        const a = size - 11 + i % 3, b = Math.floor(i / 3);
        put(a, b, bit(bits, i));
        put(b, a, bit(bits, i));
      }
    }
  }

  function placeData(matrix, reserved, words) {
    let offset = 0;
    const size = matrix.length;
    let upward = true;
    for (let right = size - 1; right >= 1; right -= 2, upward = !upward) {
      if (right === 6) right--;
      for (let i = 0; i < size; i++) {
        const y = upward ? size - 1 - i : i;
        for (let x = right; x >= right - 1; x--) {
          if (reserved[y][x]) continue;
          if (offset < words.length * 8) matrix[y][x] = bit(words[offset >> 3], 7 - offset++ % 8);
        }
      }
    }
  }

  const MASKS = [
    (x, y) => (x + y) % 2,
    (_, y) => y % 2,
    (x) => x % 3,
    (x, y) => (x + y) % 3,
    (x, y) => (Math.floor(y / 2) + Math.floor(x / 3)) % 2,
    (x, y) => x * y % 2 + x * y % 3,
    (x, y) => (x * y % 2 + x * y % 3) % 2,
    (x, y) => ((x + y) % 2 + x * y % 3) % 2,
  ];

  function linePenalty(line) {
    let score = 0;
    for (const run of line.matchAll(/0{5,}|1{5,}/g)) score += run[0].length - 2;
    const padded = "0000" + line + "0000";
    for (const _ of padded.matchAll(/(?=00001011101|10111010000)/g)) score += 40;
    return score;
  }

  function maskPenalty(matrix) {
    const size = matrix.length;
    let score = 0, dark = 0;
    for (let y = 0; y < size; y++) {
      score += linePenalty(matrix[y].join("")) + linePenalty(matrix.map((row) => row[y]).join(""));
      for (let x = 0; x < size; x++) {
        const color = matrix[y][x];
        dark += color;
        if (x > 0 && y > 0 && color === matrix[y - 1][x] && color === matrix[y][x - 1] && color === matrix[y - 1][x - 1]) {
          score += 3;
        }
      }
    }
    return score + Math.floor(Math.abs(20 * dark / (size * size) - 10)) * 10;
  }

  function chooseMask(matrix, reserved) {
    let best, lowest = Infinity;
    for (const [index, mask] of MASKS.entries()) {
      const candidate = matrix.map((row, y) => row.map((value, x) => value ^ Number(!reserved[y][x] && mask(x, y) === 0)));
      putFormat(candidate, index, (x, y, value) => { candidate[y][x] = value; });
      const score = maskPenalty(candidate);
      if (score < lowest) {
        lowest = score;
        best = candidate;
      }
    }
    return best;
  }

  function encodeQr(text) {
    if (typeof text !== "string" || text.length > 997) G.fail("bad-qr", "QR: expected text within the version 25 limit");
    const bytes = G.utf8(text);
    const version = ECC.findIndex((_, i) => i > 0 && 4 + countBits(i) + 8 * bytes.length <= 8 * dataWords(i));
    if (version < 1) G.fail("bad-qr", "QR: text is too large for version 25");
    const size = 17 + 4 * version;
    const matrix = Array.from({ length: size }, () => new Uint8Array(size));
    const reserved = matrix.map((row) => row.slice());
    placePatterns(matrix, reserved, version);
    placeData(matrix, reserved, interleave(dataCodewords(bytes, version), version));
    const modules = chooseMask(matrix, reserved);
    let path = "";
    // The four-module quiet zone is included in the SVG view box.
    for (let y = 0; y < size; y++) {
      for (let x = 0; x < size; x++) {
        if (!modules[y][x]) continue;
        const start = x;
        while (modules[y][x + 1]) x++;
        path += "M" + (start + 4) + " " + (y + 4) + "h" + (x - start + 1) + "v1H" + (start + 4) + "z";
      }
    }
    return { version, modules, viewSize: size + 8, path };
  }

  Object.assign(G, { encodeQr });
})(globalThis);
