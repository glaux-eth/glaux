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
