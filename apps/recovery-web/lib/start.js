// SPDX-License-Identifier: MIT
// Loads the app. Browsers refuse ES modules on file:// pages, so a page opened from disk loads the same library
// files as classic scripts instead. app.mjs lists them in the same order.
(function () {
  "use strict";
  const LIBRARY = [
    "keccak", "hex", "sha256", "constants", "codec", "digest", "signing", "planner", "descriptor", "capsule", "backup",
    "handoff", "qr", "rpc", "history", "multichain", "wallet", "ui",
  ];

  function load(src, props) {
    const script = Object.assign(document.createElement("script"), props);
    script.src = src;
    script.addEventListener("error", () => {
      document.getElementById("loading").textContent = `Could not load ${src}. Keep all files of this app together.`;
    });
    document.head.append(script);
    return script;
  }

  if (location.protocol === "file:") {
    // async = false keeps the order of scripts that are added by a script.
    const scripts = LIBRARY.map((name) => load(`./lib/${name}.js`, { async: false }));
    scripts[scripts.length - 1].addEventListener("load", () => globalThis.GlauxRecovery.startUi(document));
  } else {
    load("./app.mjs", { type: "module" });
  }
})();
