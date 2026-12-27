// SPDX-License-Identifier: MIT
// Entry point for browsers over HTTP and for Node. The library files attach to one shared object, in this order,
// so that a page opened from disk can load the very same files as classic scripts. See lib/start.js.
import "./lib/keccak.js";
import "./lib/hex.js";
import "./lib/sha256.js";
import "./lib/constants.js";
import "./lib/codec.js";
import "./lib/digest.js";
import "./lib/signing.js";
import "./lib/planner.js";
import "./lib/descriptor.js";
import "./lib/capsule.js";
import "./lib/backup.js";
import "./lib/handoff.js";
import "./lib/qr.js";
import "./lib/rpc.js";
import "./lib/history.js";
import "./lib/multichain.js";
import "./lib/wallet.js";
import "./lib/ui.js";

const glaux = globalThis.GlauxRecovery;

export default glaux;

if (typeof document !== "undefined") glaux.startUi(document);
