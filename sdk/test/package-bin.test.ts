// SPDX-License-Identifier: MIT

import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { accessSync, constants, mkdtempSync, readFileSync, rmSync, symlinkSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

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

for (const [mode, path, nodeArgs] of [
  ["ESM", "dist/esm/cli/main.js", []],
  ["CJS", "dist/cjs/cli/main.js", []],
  ["tsx", "src/cli/main.ts", ["--import", import.meta.resolve("tsx")]],
] as const) {
  test(`glaux-sdk --version and -V print the package version in ${mode}`, () => {
    const sdk = new URL("../", import.meta.url);
    const { version } = JSON.parse(readFileSync(new URL("package.json", sdk), "utf8"));
    const executable = fileURLToPath(new URL(path, sdk));

    for (const flag of ["--version", "-V"]) {
      const result = spawnSync(process.execPath, [...nodeArgs, executable, flag], {
        cwd: new URL("../", sdk),
        encoding: "utf8",
      });
      assert.equal(result.status, 0, result.stderr);
      assert.equal(result.stdout, `${version}\n`);
      assert.equal(result.stderr, "");
    }
  });
}

test("glaux-sdk --version and -V work through npm's bin symlink", { skip: process.platform === "win32" }, () => {
  const sdk = new URL("../", import.meta.url);
  const { version, bin } = JSON.parse(readFileSync(new URL("package.json", sdk), "utf8"));
  const dir = mkdtempSync(join(tmpdir(), "glaux-bin-"));
  try {
    const link = join(dir, "glaux-sdk");
    symlinkSync(fileURLToPath(new URL(bin["glaux-sdk"], sdk)), link);
    for (const flag of ["--version", "-V"]) {
      const result = spawnSync(process.execPath, [link, flag], { cwd: dir, encoding: "utf8" });
      assert.equal(result.status, 0, result.stderr);
      assert.equal(result.stdout, `${version}\n`);
      assert.equal(result.stderr, "");
    }
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("package.json keeps canonical npm publish metadata,exports, and runtime dependencies", () => {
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
