#!/usr/bin/env node
// SPDX-License-Identifier: MIT
/// <reference types="node" />

import { readFileSync, realpathSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { parseArgs } from "node:util";
import { performance } from "node:perf_hooks";
import { slotMaterialLength } from "../commitment.js";
import { buildDailyAuthorization, type BuildDailyAuthorizationParams } from "../pqDaily.js";
import { AddressVerificationError, hexValue, verifyAddressClaim, type BirthProofMode } from "../verifyAddress.js";
import { pqRecovery } from "./pqRecovery.js";

const help = `Usage: glaux-sdk verify-address --claim FILE|- [options]
       glaux-sdk daily-auth [--allow-exceeded-fee] [--json] <daily-auth.json|->
       glaux-sdk pq-recovery plan|pq-cert|migra|pq-spend [options] <input.json|->
       glaux-sdk --version|-V

verify-address
Read an address claim, recovery descriptor, hex segment, or binary segment.

  --manifest FILE [--allow-non-canonical]
  --account-impl ADDR   --deployer ADDR   --init-hash HEX32
  --address ADDR        (compare the computed address to an independent expectation)
  --expect-curve-key KIND:HEX  --expect-pq-pk HEX32   (repeatable)
  --expect-module ADDR:HEX32   --expect-init-policy HEX32
  --proofs all|pq|none  (default: all)   --json

Full verification requires an independently obtained canonical manifest, implementation, or init hash.
Supply independent --expect-curve-key or --expect-pq-pk values for every revealed key.
For a committed module, also supply --expect-module ADDR:HEX32 and --expect-init-policy HEX32.
The certificate covers birth only. Both partial modes report PARTIAL_VERIFIED.

daily-auth
Build a PQ daily authorization from a JSON description and print its commitments, digest and calldata.

  <daily-auth.json|->    JSON input file, or - for standard input (--input FILE|- is the same)
  --allow-exceeded-fee   build even when the estimated fee is above the fee cap
  --json                 print one JSON line

Run glaux-sdk daily-auth --help for the input fields and the exit codes.

pq-recovery
Plan, sign and assemble post-quantum recovery operations offline.

  plan       plan the calls that bring each network copy up to date
  pq-cert    certify a new PQ reserve
  migra      move the account to PQ mode
  pq-spend   spend with the PQ reserve

Run glaux-sdk pq-recovery --help for the options, the input fields and the exit codes.`;

const started = performance.now();
const elapsed = () => Math.round((performance.now() - started) * 1000) / 1000;
/** Match the sorted, single-line JSON certificate emitted by the standalone verifier. */
function jsonLine(value: unknown): string {
  if (Array.isArray(value)) return "[" + value.map(jsonLine).join(", ") + "]";
  if (value !== null && typeof value === "object") {
    const obj = value as Record<string, unknown>;
    return "{" + Object.keys(obj).sort().map(k => JSON.stringify(k) + ": " + jsonLine(obj[k])).join(", ") + "}";
  }
  return JSON.stringify(value);
}
const args = process.argv.slice(2);
const json = args.includes("--json");
function usage(message: string): never { throw new AddressVerificationError("USAGE", 2, message); }
function parse() {
  if (args.shift() !== "verify-address") usage("expected the verify-address subcommand");
  const parsed = parseArgs({ args, allowPositionals: true, tokens: true, options: {
    "birth-segment": { type: "string" }, claim: { type: "string" }, manifest: { type: "string" }, "allow-non-canonical": { type: "boolean" },
    "account-impl": { type: "string" }, deployer: { type: "string" }, "init-hash": { type: "string" },
    address: { type: "string" }, "expected-account": { type: "string" }, "expect-module": { type: "string" },
    "expected-module": { type: "string" }, "expect-init-policy": { type: "string" }, "expected-policy-hash": { type: "string" },
    "expect-curve-key": { type: "string", multiple: true }, "expect-pq-pk": { type: "string", multiple: true },
    proofs: { type: "string" }, json: { type: "boolean" }, help: { type: "boolean", short: "h" },
  } });
  const seen = new Set<string>();
  for (const token of parsed.tokens) {
    if (token.kind !== "option" || token.name === "expect-curve-key" || token.name === "expect-pq-pk") continue;
    if (seen.has(token.name)) usage(`duplicate option --${token.name}`);
    seen.add(token.name);
  }
  const files = [parsed.values.claim, parsed.values["birth-segment"], ...parsed.positionals].filter(p => p !== undefined);
  if (!parsed.values.help && files.length !== 1) usage("supply exactly one claim or birth segment");
  return { ...parsed.values, claim: files[0] };
}
function alias(first?: string, second?: string) {
  if (first !== undefined && second !== undefined && first !== second) usage("conflicting option aliases");
  return first ?? second;
}
function main() {
  if (args.length === 1 && (args[0] === "--help" || args[0] === "-h")) { console.log(help); return; }
  if (args.length === 1 && (args[0] === "--version" || args[0] === "-V")) {
    // Follow npm's bin symlink. The builds add one directory level compared with src/cli.
    const executable = realpathSync(process.argv[1]!);
    const manifest = resolve(dirname(executable), executable.endsWith(".ts") ? "../../package.json" : "../../../package.json");
    const { version } = JSON.parse(readFileSync(manifest, "utf8")) as { version: string };
    console.log(version);
    return;
  }
  let opts: ReturnType<typeof parse>;
  try { opts = parse(); } catch (error) { usage(error instanceof Error ? error.message : "invalid options"); }
  if (opts.help) { console.log(help); return; }
  if (!opts.claim) usage("--claim FILE|- is required");
  if (opts.claim === "-" && opts.manifest === "-") usage("claim and manifest cannot both read stdin");
  if (opts.proofs !== undefined && !["all", "pq", "none"].includes(opts.proofs)) usage("invalid proof mode");
  const raw = readFileSync(opts.claim === "-" ? 0 : opts.claim);
  const text = raw.toString("utf8").trim();
  const input = text.startsWith("{") ? new TextDecoder("utf-8", { fatal: true }).decode(raw) :
    /^(?:0x)?[0-9a-fA-F]+$/.test(text) ? text : raw;
  const address = alias(opts.address, opts["expected-account"]);
  const moduleSpec = alias(opts["expect-module"], opts["expected-module"]);
  const policy = alias(opts["expect-init-policy"], opts["expected-policy-hash"]);
  const module = moduleSpec?.split(":");
  if (module && module.length > 2) usage("expected ADDR:HEX32 for module");
  const curveKeys = (opts["expect-curve-key"] ?? []).map(pair => {
    const [kindText, key, extra] = pair.split(":");
    if (extra !== undefined || !kindText || !/^[1-4]$/.test(kindText)) usage("expected KIND:HEX for curve key");
    const kind = Number(kindText);
    return { kind, key: hexValue(key, "key", slotMaterialLength(kind)) };
  });
  const certificate = verifyAddressClaim(input, {
    ...(opts.manifest === undefined ? {} : { manifest: readFileSync(opts.manifest === "-" ? 0 : opts.manifest, "utf8") }),
    ...(opts.proofs === undefined ? {} : { proofs: opts.proofs as BirthProofMode }),
    allowNonCanonical: opts["allow-non-canonical"] === true,
    ...(opts["account-impl"] === undefined ? {} : { accountImpl: hexValue(opts["account-impl"], "accountImpl", 20) }),
    ...(opts["init-hash"] === undefined ? {} : { initHash: hexValue(opts["init-hash"], "initHash", 32) }),
    ...(opts.deployer === undefined ? {} : { deployer: hexValue(opts.deployer, "deployer", 20) }),
    ...(address === undefined ? {} : { address: hexValue(address, "address", 20) }),
    expect: {
      curveKeys, pqPublicKeys: (opts["expect-pq-pk"] ?? []).map(pk => hexValue(pk, "pk", 32)),
      ...(module === undefined ? {} : { initialModule: hexValue(module[0], "module", 20) }),
      ...(module?.[1] === undefined ? {} : { initialModuleCodeHash: hexValue(module[1], "moduleCodeHash", 32) }),
      ...(policy === undefined ? {} : { initPolicyHash: hexValue(policy, "initPolicyHash", 32) }),
    },
  });
  if (json) { console.log(jsonLine({ ...certificate, elapsed_ms: elapsed() })); return; }
  for (const [i, k] of certificate.curveKeys.entries()) console.log(`curve[${i}] kind ${k.kind} key ${k.key} slot ${certificate.slotHashes[i]}`);
  for (const [i, pk] of certificate.pqPublicKeys.entries()) console.log(`reserve[${i}] ${pk ?? "empty"} keyId ${certificate.keyIds[i]}`);
  for (const f of ["pqRoot", "X", "commitment", "initialModule", "initialModuleCodeHash", "initPolicyHash"] as const) {
    console.log(`${f} ${certificate[f]}`);
  }
  console.log(`not proven: ${[...certificate.unverified, ...certificate.limitations].join(", ")}`);
  console.log(`verify_address: ${certificate.status} birth n=${certificate.n} m=${certificate.m} address ${certificate.address} proofs ${certificate.proofs_checked}/${certificate.n + certificate.m}, ${elapsed()} ms`);
}

const dailyHelp = `Usage: glaux-sdk daily-auth [--allow-exceeded-fee] [--json] <daily-auth.json|->
Build a PQ daily authorization from a JSON description and print its commitments, digest and calldata.

  <daily-auth.json|->    JSON input file, or - for standard input. Fields: account, chainId, policyHash,
                         moduleEpoch, signerGeneration, signerKeyIds or signerSetRoot, nonce, validUntil,
                         calls, assetLimits, accountGasLimits, preVerificationGas, gasFees, feeCap,
                         and optional paymasterAndData
  --input FILE|-         the same input, named; give it once, as an option or as the argument
  --json                 print one JSON line
  --allow-exceeded-fee   build even when the estimated fee is above the fee cap

The digest binds the packed gas fields and the final paymasterAndData. The account gas fields must
fit the fee cap even with sponsorship or --allow-exceeded-fee.
Use decimal or 0x strings for large unsigned integers. Numbers must retain their
decimal value when parsed. Exit codes: 0 allowed,
1 fee cap exceeded without --allow-exceeded-fee, 2 invalid input or usage.`;

const UINT_TEXT = /^(?:0|[1-9][0-9]*|0x[0-9a-fA-F]+)$/;
const DECIMAL_TEXT = /^[0-9]+(?:\.[0-9]+)?$/;

/** Normalize valid decimal text to significant digits and a base-ten exponent. */
function normalizedDecimal(text: string): string {
  const [mantissa = "", exponent = "0"] = text.toLowerCase().split("e");
  const [whole = "", fraction = ""] = mantissa.split(".");
  const digits = (whole + fraction).replace(/^0+/, "");
  if (digits === "") return "0";
  const significant = digits.replace(/0+$/, "");
  return `${significant}e${Number(exponent) - fraction.length + digits.length - significant.length}`;
}

function exactNumber(text: string, name: string): number {
  const value = Number(text);
  if (text.startsWith("-") || !Number.isFinite(value) || normalizedDecimal(text) !== normalizedDecimal(String(value))) {
    throw new Error(`${name} must be a non-negative number that retains its decimal value when parsed`);
  }
  return value;
}

function parseDailyJson(text: string): unknown {
  let raw: unknown;
  try { raw = JSON.parse(text); } catch { throw new Error("input is not valid JSON"); }
  // Inspect numeric tokens outside strings, including on Node versions without reviver source text.
  const tokens = /"(?:[^"\\]|\\.)*"|(-?\d+(?:\.\d+)?(?:[eE][+-]?\d+)?)/gs;
  for (const [, number] of text.matchAll(tokens)) {
    if (number !== undefined) exactNumber(number, "a JSON number");
  }
  return raw;
}

function isPlain(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}
function uintInput(value: unknown, name: string): unknown {
  if (typeof value !== "string") return value;
  if (!UINT_TEXT.test(value)) throw new Error(`${name} must be an unsigned integer`);
  return BigInt(value);
}
function feeInput(value: unknown, name: string): unknown {
  if (typeof value !== "string") return value;
  if (UINT_TEXT.test(value)) return BigInt(value);
  if (!DECIMAL_TEXT.test(value)) throw new Error(`${name} must be a decimal number`);
  return exactNumber(value, name);
}
/** Copy a plain object with `convert` applied to the listed fields; anything else is passed on to be refused later. */
function convertFields(value: unknown, fields: readonly string[], name: string, convert: (v: unknown, n: string) => unknown): unknown {
  if (!isPlain(value)) return value;
  const out: Record<string, unknown> = { ...value };
  for (const field of fields) if (Object.hasOwn(out, field)) out[field] = convert(out[field], `${name}.${field}`);
  return out;
}
function convertList(value: unknown, fields: readonly string[], name: string): unknown {
  if (!Array.isArray(value)) return value;
  return value.map((item, i) => convertFields(item, fields, `${name}[${i}]`, uintInput));
}
function dailyInput(raw: unknown): BuildDailyAuthorizationParams {
  const uintFields = ["chainId", "moduleEpoch", "signerGeneration", "nonce", "validUntil", "preVerificationGas"];
  const top = convertFields(raw, uintFields, "input", uintInput);
  if (!isPlain(top)) throw new Error("input must be a JSON object");
  const out: Record<string, unknown> = { ...top };
  if (Object.hasOwn(out, "allowExceededFee") && typeof out["allowExceededFee"] !== "boolean") {
    throw new Error("input.allowExceededFee must be a boolean");
  }
  if (Object.hasOwn(out, "calls")) out["calls"] = convertList(out["calls"], ["value"], "calls");
  if (Object.hasOwn(out, "assetLimits")) out["assetLimits"] = convertList(out["assetLimits"], ["maxAmount"], "assetLimits");
  if (Object.hasOwn(out, "feeCap")) {
    out["feeCap"] = convertFields(out["feeCap"], ["maxFeeUsd", "ethUsd", "executionGas", "gasPriceGwei", "l1DataFeeWei"], "feeCap", feeInput);
  }
  return out as unknown as BuildDailyAuthorizationParams;
}
function printable(value: unknown): unknown {
  if (typeof value === "bigint") return value.toString();
  if (Array.isArray(value)) return value.map(printable);
  if (isPlain(value)) return Object.fromEntries(Object.entries(value).filter(([, v]) => v !== undefined).map(([k, v]) => [k, printable(v)]));
  return value;
}
function dailyAuth(argv: string[]): number {
  const wantsJson = argv.includes("--json");
  const fail = (code: number, status: string, message: string): number => {
    if (wantsJson) console.log(jsonLine({ status, error: message }));
    else console.error(`daily_auth: ${status} (${message})`);
    return code;
  };
  try {
    const parsed = parseArgs({ args: argv, allowPositionals: true, tokens: true, options: {
      input: { type: "string" }, json: { type: "boolean" }, "allow-exceeded-fee": { type: "boolean" }, help: { type: "boolean", short: "h" },
    } });
    const seen = new Set<string>();
    for (const token of parsed.tokens) {
      if (token.kind !== "option") continue;
      if (seen.has(token.name)) throw new Error(`duplicate option --${token.name}`);
      seen.add(token.name);
    }
    if (parsed.values.help) { console.log(dailyHelp); return 0; }
    // The input is named once: as the argument or as --input, never both.
    const inputs = [parsed.values.input, ...parsed.positionals].filter((path) => path !== undefined);
    if (inputs.length !== 1) throw new Error("supply exactly one input: <daily-auth.json|-> or --input FILE|-");
    const input = inputs[0] as string;
    const text = readFileSync(input === "-" ? 0 : input, "utf8");
    // Build with the fee check open so that every other field is validated first; the verdict is applied below.
    const built = buildDailyAuthorization({ ...dailyInput(parseDailyJson(text)), allowExceededFee: true });
    const exceeded = !built.fee.allowed && parsed.values["allow-exceeded-fee"] !== true;
    if (exceeded) return fail(1, "FEE_CAP_EXCEEDED", "the estimated fee is above the fee cap");
    const result = printable({ status: built.fee.allowed ? "ALLOWED" : "ALLOWED_EXCEEDED_FEE", ...built });
    if (wantsJson) { console.log(jsonLine(result)); return 0; }
    const r = result as Record<string, unknown> & { fee: Record<string, unknown> };
    for (const f of ["signerSetRoot", "callsHash", "limitsHash", "gasHash", "encoding", "digest", "callData"]) console.log(`${f} ${String(r[f])}`);
    console.log(`fee estimated ${String(r.fee["estimatedFeeWei"])} wei, cap ${String(r.fee["maxFeeWei"])} wei, ~${String(r.fee["estimatedFeeUsd"])} USD`);
    console.log(`fee bound by the gas fields ${String(r["maxOperationFeeWei"])} wei`);
    console.log(`daily_auth: ${String(r["status"])}`);
    return 0;
  } catch (error) {
    return fail(2, "ERROR", error instanceof Error ? error.message : "invalid input");
  }
}

if (process.argv[2] === "daily-auth") process.exitCode = dailyAuth(process.argv.slice(3));
else if (process.argv[2] === "pq-recovery") {
  void pqRecovery(process.argv.slice(3), jsonLine).then((code) => { process.exitCode = code; });
} else try { main(); }
catch (error) {
  const failure = error instanceof AddressVerificationError ? error :
    new AddressVerificationError("BAD_INPUT", 2, error instanceof Error ? error.message : "invalid input");
  if (json) console.log(jsonLine({ status: failure.exitCode === 1 ? "FAILED" : "ERROR", error: failure.message, elapsed_ms: elapsed() }));
  else console.error(`verify_address: ${failure.code} (${failure.message})`);
  process.exitCode = failure.exitCode;
}
