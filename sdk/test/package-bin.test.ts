// SPDX-License-Identifier: MIT

import assert from "node:assert/strict";
import { accessSync, constants, readFileSync } from "node:fs";
import test from "node:test";

test("glaux-sdk uses npm's canonical bin path and points to the built executable", () => {
  const sdk = new URL("../", import.meta.url);
  const manifest = JSON.parse(readFileSync(new URL("package.json", sdk), "utf8"));
  const target = manifest.bin?.["glaux-sdk"];

  // npm publish reports a correction for a leading "./", even when the file exists.
  assert.equal(target, "dist/esm/cli/main.js");
  const executable = new URL(target, sdk);
  accessSync(executable, constants.X_OK);
  assert.match(readFileSync(executable, "utf8"), /^#!\/usr\/bin\/env node\r?\n/);
});

test("package.json keeps canonical npm publish metadata, exports, and runtime dependencies", () => {
  const sdk = new URL("../", import.meta.url);
  const manifest = JSON.parse(readFileSync(new URL("package.json", sdk), "utf8"));

  assert.equal(manifest.name, "@glaux-eth/sdk");
  assert.equal(manifest.license, "MIT");
  assert.equal(manifest.homepage, "https://github.com/glaux-eth/glaux/tree/main/sdk#readme");
  assert.deepEqual(manifest.repository, {
    type: "git",
    url: "git+https://github.com/glaux-eth/glaux.git",
    directory: "sdk",
  });
  assert.deepEqual(manifest.bugs, {
    url: "https://github.com/glaux-eth/glaux/issues",
    email: "glaux-eth@protonmail.com",
  });
  assert.deepEqual(manifest.publishConfig, { access: "public" });
  assert.deepEqual(Object.keys(manifest.dependencies).sort(), ["@noble/curves", "@noble/hashes"]);
  assert.deepEqual(Object.keys(manifest.exports), [".", "./node", "./viem", "./package.json"]);
  assert.deepEqual(manifest.files, ["dist", "README.md", "LICENSE"]);
});
