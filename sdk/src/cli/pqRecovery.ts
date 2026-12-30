// SPDX-License-Identifier: MIT
/// <reference types="node" />

/**
 * `glaux-sdk pq-recovery`: plan, sign and assemble the post-quantum recovery operations offline.
 *
 * Nothing here opens a network connection. A secret key is read from an environment variable or a private file,
 * never from the arguments or the JSON input, and its buffers are cleared before the command returns. A signature
 * is made only after its position is reserved in a journal, unless the caller opts out by name.
 */

import { randomUUID } from "node:crypto";
import {
  type BigIntStats, closeSync, constants, fchmodSync, fstatSync, fsyncSync, linkSync, lstatSync, openSync,
  readSync, realpathSync, renameSync, unlinkSync, writeFileSync,
} from "node:fs";
import { basename, dirname, join, sep } from "node:path";
import { parseArgs } from "node:util";

import { type Address, type Hex32, WORD_LENGTH, assertHex, bytesToHex, toUint } from "../bytes.js";
import {
  type DecodedCall, type HashOpening, type PqCertificate, type PqPair, type PqSig,
  CERTIFICATES_MAX, PQ_SIG_LEN, SLH_SIG_LEN, decodeCalls, decodePqCertificate, decodePqSig, encodeCalls,
  encodeHashOpening, encodeMigraCalldata, encodePqCertCalldata, encodePqCertificate, encodePqSig,
  encodePqSpendCalldata, hashOpeningCommitment, maskPositions, newKeyMask,
} from "../codec/index.js";
import { assertModuleTriple, keyId, pqRoot } from "../commitment.js";
import { EPOCH_MAX, NONCE_MAX, PQ_SLOTS, ZERO_WORD } from "../constants.js";
import { callsHash, migraDigest, pqcertDigest, pqcertkeyDigest, pqspendDigest } from "../digests.js";
import { CodecError, CommitmentError, EquivocationError, GlauxError, SignerError } from "../errors.js";
import type { MigraJournalRecord, PqCertJournalRecord } from "../journal.js";
import { FileJournalStore, syncDirectory } from "../node/fileJournal.js";
import { type RecoveryDescriptor, JsonScanner } from "../recovery/descriptor.js";
import { type MultichainCopyStatus, type MultichainFanoutOptions, planMultichainFanout } from "../recovery/fanout.js";
import {
  SLH_SK_LEN, signSlhDsaSha2_128s, slhPublicKeyFromSecret, verifyPqPair, verifyPqSig, verifySlhDsaSha2_128s,
} from "../signers/index.js";
import { hashText, requireAddress } from "../strict.js";
import { type Fields, requireChainId, requireKnownFields, requireRecord, requireValidUntil } from "../support.js";

const help = `Usage: glaux-sdk pq-recovery plan [--json] <input.json|->
       glaux-sdk pq-recovery pq-cert [--json] [--digest-only] [JOURNAL] [KEY] <input.json|->
       glaux-sdk pq-recovery migra [--json] [--digest-only] [JOURNAL] [KEY-A] [KEY-B] <input.json|->
       glaux-sdk pq-recovery pq-spend [--json] [--digest-only] [JOURNAL] [KEY-A] [KEY-B] <input.json|->

Plan, sign and assemble post-quantum recovery operations offline.

plan      Plan the calls that bring each network copy to the head of a recovery descriptor.
          Fields: descriptor, targets, and optional options.
          options.trustedManifest pins the deployment. Set options.allowNonCanonical to true for a test manifest.
pq-cert   Certify a new PQ reserve. Fields: account, modePq, opening, newKeyIds, and optional signerIndex
          and signatures. opening holds pqEpoch and keyIds, and also n, slotHashes and salt when modePq is
          false. The certificate needs two keys of the current reserve and every key it adds, one run per
          key: append each pqSig that is printed to signatures and run again with the next key.
migra     Move the account to PQ mode. Fields: account, opening, module, moduleCodeHash, initPolicyHash, and
          optional certificates, indexA, indexB, pkA and pkB.
pq-spend  Spend with the PQ reserve. Fields: account, chainId, opening, nonce, validUntil, calls (each with to,
          value, minCallGas and data), and optional indexA, indexB, pkA and pkB.

JOURNAL   --journal FILE         reserve the operation in FILE before signing (required to sign)
          --unsafe-no-journal    sign without a journal: nothing then stops a second, conflicting signature
          pq-cert and migra share one journal. pq-spend needs a journal file of its own.
          Keep journals in a private directory on a local filesystem. Use the same journal for every signer.
KEY       --sk-env VAR           read the 64-byte secret key, as hex, from the environment variable VAR
          --sk-file FILE         read it from FILE, as hex or raw bytes: a regular file with mode 0600 or less
KEY-A     --sk-env-a, --sk-file-a, or --sig-a HEX for an existing signature
KEY-B     --sk-env-b, --sk-file-b, or --sig-b HEX for an existing signature
          HEX is a pqSig as printed by this command, or a bare signature with its public value in pkA or pkB.
          One side alone gives a PARTIAL result. Two sides give the calldata.

  --digest-only   print what would be signed and stop: no key, signature or journal is read
  --json          print one JSON line, including for errors and help
  --              end options before an input path that starts with a dash

Secret keys are never accepted as arguments or in the JSON input. Write unsigned integers as decimal or 0x
strings. JSON numbers are accepted up to 2^53 - 1. Input JSON is limited to 64 MiB.
Exit codes: 0 done (plan: also when a copy has diverged, read its status), 1 refused because of a conflicting
signed record, 2 invalid input or usage.`;

/** What a subcommand prints: the JSON object, or the lines for a reader. */
interface Report {
  readonly json: Readonly<Record<string, unknown>>;
  readonly text: readonly string[];
}

type OptionValues = Readonly<Record<string, string | boolean | undefined>>;

interface Command {
  readonly options: readonly string[];
  readonly run: (input: Fields, values: OptionValues) => Report;
}

// ---------------------------------------------------------------------------------------------------------------
// Arguments and JSON input.
// ---------------------------------------------------------------------------------------------------------------

const UINT_TEXT = /^(?:0|[1-9][0-9]*|0x[0-9a-fA-F]+)$/;
const ENV_NAME = /^[A-Za-z_][A-Za-z0-9_]*$/;
const SECRET_OPTION = /^--?(?:sk|secret|secret-?key|private-?key|seed|mnemonic)(?:-?[ab])?(?:=|$)/i;
const SECRET_FIELD = /^(?:sk|secret|secretkey|privatekey|seed|skseed|mnemonic)[ab]?$/;
const SECRET_ARGUMENT = /^(?:--[^=]+=)?(?:0x)?[0-9a-f]{128}$/i;
const PROTOTYPE_FIELDS = new Set(["__proto__", "constructor", "prototype"]);
const LONG_HEX = /[0-9a-fA-F]{64,}/g;
const URL_TEXT = /\b[a-z][a-z0-9+.-]*:\/\/[^\s"'<>]+/gi;
const JSON_MAX = 64 * 1024 * 1024;
const READ_REGULAR = constants.O_RDONLY | (constants.O_NOFOLLOW ?? 0) | (constants.O_NONBLOCK ?? 0);

function errorCode(cause: unknown): string | undefined {
  const code: unknown = cause instanceof Error ? (cause as { readonly code?: unknown }).code : undefined;
  return typeof code === "string" && /^[A-Z0-9_]+$/.test(code) ? code : undefined;
}

/** Report the system error code without quoting the path in the underlying message. */
function errno(cause: unknown): string {
  const code = errorCode(cause);
  return code === undefined ? "" : ` (${code})`;
}

function text(values: OptionValues, name: string): string | undefined {
  const value = values[name];
  return typeof value === "string" ? value : undefined;
}

function optionArguments(argv: readonly string[]): readonly string[] {
  const end = argv.indexOf("--");
  return end < 0 ? argv : argv.slice(0, end);
}

function parseCommandLine(argv: readonly string[], allowed: readonly string[]) {
  if (optionArguments(argv).some((arg) => SECRET_OPTION.test(arg)) || argv.some((arg) => SECRET_ARGUMENT.test(arg))) {
    throw new SignerError("a secret key is never accepted as an argument: use --sk-env or --sk-file");
  }
  let parsed;
  try {
    parsed = parseArgs({ args: [...argv], allowPositionals: true, tokens: true, options: {
      json: { type: "boolean" }, help: { type: "boolean", short: "h" }, "digest-only": { type: "boolean" },
      journal: { type: "string" }, "unsafe-no-journal": { type: "boolean" },
      "sk-env": { type: "string" }, "sk-file": { type: "string" },
      "sk-env-a": { type: "string" }, "sk-file-a": { type: "string" }, "sig-a": { type: "string" },
      "sk-env-b": { type: "string" }, "sk-file-b": { type: "string" }, "sig-b": { type: "string" },
    } });
  } catch (cause) {
    // Node's diagnostics can quote an entire unknown argument, including any credentials pasted into it.
    if (errorCode(cause) === "ERR_PARSE_ARGS_UNKNOWN_OPTION") throw new CodecError("unknown option");
    throw new CodecError("an option has a missing or invalid value");
  }
  const seen = new Set<string>();
  for (const token of parsed.tokens) {
    if (token.kind !== "option") continue;
    const name: string = token.name;
    if (!allowed.includes(name)) throw new CodecError(`--${name} is not an option of this subcommand`);
    if (seen.has(name)) throw new CodecError(`duplicate option --${name}`);
    if (token.value !== undefined && (token.value.length === 0 || token.value.startsWith("-") || token.value.includes("\0"))) {
      throw new CodecError(`--${name} requires a nonempty value. Prefix a path starting with a dash with ./`);
    }
    seen.add(name);
  }
  const values: OptionValues = { ...parsed.values };
  return { values, positionals: parsed.positionals };
}

function checkInputFields(value: unknown): void {
  if (typeof value !== "object" || value === null) return;
  for (const [key, item] of Object.entries(value)) {
    if (SECRET_FIELD.test(key.replace(/[_-]/g, "").toLowerCase())) {
      throw new SignerError("the JSON input must not carry a secret key: use --sk-env or --sk-file");
    }
    if (PROTOTYPE_FIELDS.has(key)) throw new CodecError("the JSON input contains a forbidden prototype field");
    checkInputFields(item);
  }
}

/** Use the same strict scanner and field checks for the request and a JSON-text manifest. */
function parseInputJson(content: string, name: string): unknown {
  let raw: unknown;
  try {
    raw = new JsonScanner(content).document();
  } catch (cause) {
    const message = cause instanceof CodecError ? cause.message.replace(/duplicate key [\s\S]* at offset/, "duplicate key at offset")
      : "invalid JSON";
    throw new CodecError(message.replace(/^descriptor JSON/, `${name} JSON`));
  }
  checkInputFields(raw);
  return raw;
}

function regularStat(path: string, label: string): BigIntStats {
  const stat = lstatSync(path, { bigint: true });
  if (!stat.isFile() || stat.nlink !== 1n) throw new CodecError(`${label} must be a regular file with a single link`);
  return stat;
}

function openedStat(fd: number, before: BigIntStats, label: string): BigIntStats {
  const stat = fstatSync(fd, { bigint: true });
  if (!stat.isFile() || stat.nlink !== 1n || stat.dev !== before.dev || stat.ino !== before.ino) {
    throw new CodecError(`${label} changed while it was opened`);
  }
  return stat;
}

function checkJsonSize(size: bigint, label: string): void {
  if (size > BigInt(JSON_MAX)) throw new CodecError(`${label} exceeds 64 MiB`);
}

function readJsonFile(path: string, before: BigIntStats, label: string): Buffer {
  const fd = openSync(path, READ_REGULAR);
  try {
    checkJsonSize(openedStat(fd, before, label).size, label);
    const chunks: Buffer[] = [];
    let length = 0;
    for (;;) {
      const chunk = Buffer.allocUnsafe(Math.min(64 * 1024, JSON_MAX + 1 - length));
      const count = readSync(fd, chunk, 0, chunk.length, null);
      if (count === 0) return Buffer.concat(chunks, length);
      length += count;
      checkJsonSize(BigInt(length), label);
      chunks.push(chunk.subarray(0, count));
    }
  } finally {
    closeSync(fd);
  }
}

async function readStdin(): Promise<Buffer> {
  const chunks: Buffer[] = [];
  let length = 0;
  for await (const chunk of process.stdin as AsyncIterable<Buffer>) {
    length += chunk.length;
    checkJsonSize(BigInt(length), "the JSON input");
    chunks.push(chunk);
  }
  return Buffer.concat(chunks, length);
}

async function readInput(path: string): Promise<Fields> {
  let content: string;
  try {
    const bytes = path === "-" ? await readStdin() : readJsonFile(path, regularStat(path, "the JSON input"), "the JSON input");
    content = new TextDecoder("utf-8", { fatal: true }).decode(bytes);
  } catch (cause) {
    if (cause instanceof GlauxError) throw cause;
    throw new CodecError(`cannot read the JSON input${errno(cause)}`);
  }
  return requireRecord(parseInputJson(content, "input"), "input");
}

/** An unsigned integer of the JSON input. A number that other JSON tools would round must be written as a string. */
function uint(value: unknown, bits: number, name: string): bigint {
  if (typeof value === "string") {
    if (!UINT_TEXT.test(value)) throw new CodecError(`${name} must be an unsigned integer in decimal or 0x form`);
    const hex = value.startsWith("0x");
    const digits = hex ? value.slice(2).replace(/^0+/, "") || "0" : value;
    if (digits.length > (hex ? Math.ceil(bits / 4) : Math.ceil(bits * Math.log10(2)))) {
      throw new CodecError(`${name} is out of range for uint${bits}`);
    }
    return toUint(BigInt(hex ? `0x${digits}` : digits), bits, name);
  }
  if (typeof value !== "bigint") throw new CodecError(`${name} must be an unsigned integer`);
  if (value > BigInt(Number.MAX_SAFE_INTEGER)) {
    throw new CodecError(`${name} is above 2^53 - 1: write it as a string`);
  }
  return toUint(value, bits, name);
}

function list(value: unknown, name: string): readonly unknown[] {
  if (!Array.isArray(value)) throw new CodecError(`${name} must be an array`);
  return value as readonly unknown[];
}

function word(value: unknown, name: string): Hex32 {
  return assertHex(value, name, WORD_LENGTH);
}

/** The four fingerprints of a reserve that can sign: at least two, and no two alike. */
function reserveKeyIds(value: unknown, name: string): Hex32[] {
  const items = list(value, name);
  if (items.length !== PQ_SLOTS) throw new CodecError(`${name} must have ${PQ_SLOTS} entries, got ${items.length}`);
  const ids = items.map((item, index) => word(item, `${name}[${index}]`));
  const held = ids.filter((id) => id !== ZERO_WORD);
  if (held.length < 2 || new Set(held).size !== held.length) {
    throw new CommitmentError(`${name} must hold at least two nonzero fingerprints, all different`);
  }
  return ids;
}

interface Reserve {
  readonly pqEpoch: number;
  readonly keyIds: readonly Hex32[];
  readonly root: Hex32;
}

function readReserve(opening: Fields, name: string): Reserve {
  const pqEpoch = Number(uint(opening.pqEpoch, 32, `${name}.pqEpoch`));
  if (pqEpoch === 0) throw new CommitmentError(`${name}.pqEpoch must be at least 1`);
  const keyIds = reserveKeyIds(opening.keyIds, `${name}.keyIds`);
  return { pqEpoch, keyIds, root: pqRoot(pqEpoch, keyIds) };
}

function readPqReserve(value: unknown, name: string): Reserve {
  const opening = requireRecord(value, name);
  requireKnownFields(opening, ["pqEpoch", "keyIds"], name, "a PQ opening");
  return readReserve(opening, name);
}

function slotIndex(value: unknown, name: string): number {
  const index = Number(uint(value, 8, name));
  if (index >= PQ_SLOTS) throw new CodecError(`${name} must be 0 to ${PQ_SLOTS - 1}, got ${index}`);
  return index;
}

// ---------------------------------------------------------------------------------------------------------------
// Secret keys.
// ---------------------------------------------------------------------------------------------------------------

/** No accepted key file is longer: 128 hex digits, a prefix and a few bytes of trailing whitespace. */
const KEY_FILE_MAX = 256;

function hexNibble(code: number | undefined): number {
  if (code === undefined) return -1;
  if (code >= 0x30 && code <= 0x39) return code - 0x30;
  const lower = code | 0x20;
  return lower >= 0x61 && lower <= 0x66 ? lower - 0x57 : -1;
}

/** Decode in place, then copy exactly the key bytes. The caller wipes the input buffer. */
function decodeSecret(raw: Uint8Array, option: string, allowRaw: boolean): Uint8Array {
  if (allowRaw && raw.length === SLH_SK_LEN) return new Uint8Array(raw);
  let end = raw.length;
  while (end > 0 && [0x09, 0x0a, 0x0d, 0x20].includes(raw[end - 1] as number)) end--;
  const start = raw[0] === 0x30 && raw[1] === 0x78 ? 2 : 0;
  let index = 0;
  if (end - start === 2 * SLH_SK_LEN) {
    for (; index < SLH_SK_LEN; index++) {
      const high = hexNibble(raw[start + 2 * index]);
      const low = hexNibble(raw[start + 2 * index + 1]);
      if (high < 0 || low < 0) break;
      raw[index] = (high << 4) | low;
    }
  }
  if (index === SLH_SK_LEN) return new Uint8Array(raw.subarray(0, SLH_SK_LEN));
  throw new SignerError(`${option} must give a ${SLH_SK_LEN}-byte secret key as ${2 * SLH_SK_LEN} hex digits${allowRaw ? " or raw bytes" : ""}`);
}

function secretFromEnv(name: string, option: string): Uint8Array {
  // The name is not repeated in a message: a key pasted in its place would be printed.
  if (!ENV_NAME.test(name)) throw new SignerError(`${option} must be the name of an environment variable`);
  const value = process.env[name];
  if (value === undefined || value === "") throw new SignerError(`the variable named by ${option} is not set`);
  const raw = Buffer.from(value, "utf8");
  try {
    return decodeSecret(raw, option, false);
  } finally {
    raw.fill(0);
  }
}

function secretFromFile(path: string, option: string): Uint8Array {
  let raw: Uint8Array | undefined;
  try {
    const label = `the file named by ${option}`;
    const link = regularStat(path, label);
    const fd = openSync(path, READ_REGULAR);
    let length = 0;
    try {
      const stat = openedStat(fd, link, label);
      if (process.platform !== "win32" && (stat.mode & 0o077n) !== 0n) {
        throw new SignerError(`the file named by ${option} is open to group or others: set its mode to 0600`);
      }
      if (stat.size > KEY_FILE_MAX) throw new SignerError(`the file named by ${option} is too long for a secret key`);
      // The file can grow after fstat. Read at most one byte past the cap to detect this.
      raw = new Uint8Array(KEY_FILE_MAX + 1);
      while (length < raw.length) {
        const count = readSync(fd, raw, length, raw.length - length, null);
        if (count === 0) break;
        length += count;
      }
      if (length > KEY_FILE_MAX) throw new SignerError(`the file named by ${option} is too long for a secret key`);
    } finally {
      closeSync(fd);
    }
    return decodeSecret(raw.subarray(0, length), option, true);
  } catch (cause) {
    if (cause instanceof GlauxError) throw cause;
    throw new SignerError(`cannot read the file named by ${option}${errno(cause)}`);
  } finally {
    raw?.fill(0);
  }
}

/** The key options of one side. `suffix` is empty, `-a` or `-b`. */
function hasSecret(values: OptionValues, suffix: string): boolean {
  return text(values, `sk-env${suffix}`) !== undefined || text(values, `sk-file${suffix}`) !== undefined;
}

function checkConflicts(values: OptionValues): void {
  if (values.journal !== undefined && values["unsafe-no-journal"] === true) {
    throw new SignerError("--journal and --unsafe-no-journal are exclusive");
  }
  for (const suffix of ["", "-a", "-b"]) {
    if (values[`sk-env${suffix}`] !== undefined && values[`sk-file${suffix}`] !== undefined) {
      throw new SignerError(`--sk-env${suffix} and --sk-file${suffix} are exclusive`);
    }
    if (values[`sig${suffix}`] !== undefined && hasSecret(values, suffix)) {
      throw new SignerError(`--sig${suffix} and a key source are exclusive`);
    }
  }
}

interface LoadedKey {
  readonly secret: Uint8Array;
  readonly pk: Hex32;
  readonly id: Hex32;
}

/** Load the key of one side. The caller clears `secret`. */
function loadKey(values: OptionValues, suffix: string): LoadedKey {
  const env = text(values, `sk-env${suffix}`);
  const secret = env !== undefined ? secretFromEnv(env, `--sk-env${suffix}`)
    : secretFromFile(text(values, `sk-file${suffix}`) ?? "", `--sk-file${suffix}`);
  try {
    const pk = slhPublicKeyFromSecret(secret);
    return { secret, pk, id: keyId(pk) };
  } catch (cause) {
    secret.fill(0);
    throw cause;
  }
}

/** Sign a digest and check the result before it leaves the process. */
function sign(key: LoadedKey, index: number, digest: Hex32): PqSig {
  const signature = signSlhDsaSha2_128s(key.secret, digest);
  if (!verifySlhDsaSha2_128s(key.pk, digest, signature)) {
    throw new SignerError(`the new signature of key ${index} does not verify: its secret key is damaged`);
  }
  return { index, pk: key.pk, sig: bytesToHex(signature) };
}

// ---------------------------------------------------------------------------------------------------------------
// Journals.
// ---------------------------------------------------------------------------------------------------------------

type JournalStatus = "reserved" | "existing" | "unsafe-none" | "not-needed";

/** Check the journal options before any key is read. Assembling existing signatures needs no journal. */
function journalPath(values: OptionValues, signing: boolean): string | undefined {
  const path = text(values, "journal");
  if (path === undefined) {
    if (signing && values["unsafe-no-journal"] !== true) {
      throw new SignerError("--journal FILE is required to sign: --unsafe-no-journal gives up the protection against conflicting signatures");
    }
    return undefined;
  }
  const name = basename(path);
  if (name === "." || name === ".." || path.endsWith("/") || path.endsWith(sep)) {
    throw new SignerError("--journal must name a file");
  }
  try {
    return join(realpathSync.native(dirname(path)), name);
  } catch (cause) {
    throw new GlauxError(`cannot resolve the directory named by --journal${errno(cause)}`);
  }
}

function journalStat(path: string): BigIntStats | undefined {
  try {
    const stat = regularStat(path, "the journal");
    checkJsonSize(stat.size, "the journal");
    return stat;
  } catch (cause) {
    if (errorCode(cause) === "ENOENT") return undefined;
    throw cause;
  }
}

function reserveRecord(path: string, record: PqCertJournalRecord | MigraJournalRecord): JournalStatus {
  try {
    const store = new FileJournalStore(path, { requireExisting: journalStat(path) !== undefined });
    // The shared store creates its files with mode 0600. Keep those owner bits available during the synchronous write.
    const mask = process.umask();
    const privateMask = mask & ~0o600;
    if (privateMask !== mask) process.umask(privateMask);
    let answer;
    try {
      answer = store.reserveOrVerify(record);
    } finally {
      if (privateMask !== mask) process.umask(mask);
    }
    if (answer.payloadHash !== record.payloadHash) {
      throw new EquivocationError("the journal holds another payload for this operation: nothing was signed");
    }
    return answer.status;
  } catch (cause) {
    if (cause instanceof EquivocationError) throw cause;
    if (cause instanceof GlauxError) {
      throw new GlauxError(cause.message.replaceAll(path, "--journal"), { cause });
    }
    throw new GlauxError(`cannot reserve the journal${errno(cause)}`, { cause });
  }
}

const SPEND_JOURNAL_SCHEMA = "glaux-pq-spend-journal/v1";
const SPEND_POSITION = /^0x[0-9a-f]{40}:([1-9][0-9]{0,77}):(0|[1-9][0-9]{0,12})$/;

function encodeSpendJournal(entries: ReadonlyMap<string, string>): string {
  const body = { schema: SPEND_JOURNAL_SCHEMA, entries: [...entries] };
  return JSON.stringify({ ...body, checksum: hashText(JSON.stringify(body)) }) + "\n";
}

function readSpendJournal(path: string, previous: BigIntStats | undefined): Map<string, Hex32> {
  const entries = new Map<string, Hex32>();
  if (previous === undefined) return entries;
  const bytes = readJsonFile(path, previous, "the journal");
  try {
    const raw = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(bytes);
    const document = requireRecord(JSON.parse(raw), "journal");
    for (const entry of list(document.entries, "entries")) {
      const [position, digest] = list(entry, "entry");
      if (typeof position !== "string") throw new CodecError("invalid spend journal position");
      const [, chainId, nonce] = SPEND_POSITION.exec(position) ?? [];
      if (chainId === undefined || nonce === undefined || uint(nonce, 40, "journal nonce") >= NONCE_MAX) {
        throw new CodecError("invalid spend journal position");
      }
      requireChainId(uint(chainId, 256, "journal chainId"), "journal chainId");
      if (entries.has(position)) throw new CodecError("duplicate spend journal position");
      entries.set(position, word(digest, "journal digest"));
    }
    // Comparing the exact bytes also refuses another schema, extra fields, duplicates and a wrong checksum.
    if (encodeSpendJournal(entries) !== raw) throw new CodecError("invalid journal encoding");
  } catch (cause) {
    throw new GlauxError("not a valid PQ spend journal, refusing to sign: pq-spend needs a journal file of its own", { cause });
  }
  return entries;
}

function verifySpendPath(path: string, previous: BigIntStats): void {
  const current = journalStat(path);
  if (current?.dev !== previous.dev || current.ino !== previous.ino || current.ctimeNs !== previous.ctimeNs) {
    throw new GlauxError("the journal changed before the reservation could be confirmed");
  }
}

function writeSpendJournal(path: string, previous: BigIntStats | undefined, data: string): void {
  checkJsonSize(BigInt(Buffer.byteLength(data)), "the journal");
  const temp = `${path}.${randomUUID()}.tmp`;
  const fd = openSync(temp, "wx", 0o600);
  try {
    let synced = false;
    try {
      fchmodSync(fd, 0o600);
      writeFileSync(fd, data);
      fsyncSync(fd);
      synced = true;
    } finally {
      try {
        closeSync(fd);
      } catch (cause) {
        if (synced) throw cause;
      }
    }
    if (previous === undefined) {
      // Publish a complete new journal without replacing a file that appeared after the initial read.
      linkSync(temp, path);
      unlinkSync(temp);
    } else {
      verifySpendPath(path, previous);
      renameSync(temp, path);
    }
  } catch (cause) {
    try {
      unlinkSync(temp);
    } catch {
      // Preserve the write, sync or rename failure.
    }
    throw cause;
  }
}

/**
 * Hold one digest per account, network and nonce. `FileJournalStore` records the operations that travel between
 * networks and has no record for a spend, so spends are kept in a separate file with the same write discipline.
 */
function reserveSpend(file: string, position: string, digest: Hex32): JournalStatus {
  const lock = `${file}.lock`;
  let fd: number;
  try {
    fd = openSync(lock, "wx", 0o600);
  } catch (cause) {
    throw new GlauxError(`cannot acquire journal lock${errno(cause)}: check for an active writer or a stale lock`);
  }
  let completed = false;
  try {
    closeSync(fd);
    const previous = journalStat(file);
    const entries = readSpendJournal(file, previous);
    const held = entries.get(position);
    if (held !== undefined && held !== digest) {
      throw new EquivocationError(`the journal already holds a different spend for ${position}: nothing was signed`);
    }
    if (held === undefined) writeSpendJournal(file, previous, encodeSpendJournal(entries.set(position, digest)));
    else if (previous !== undefined) verifySpendPath(file, previous);
    // A rename can be visible before its directory is synced: an identical retry syncs it again.
    syncDirectory(file);
    completed = true;
    return held === undefined ? "reserved" : "existing";
  } catch (cause) {
    if (cause instanceof GlauxError) throw cause;
    throw new GlauxError(`cannot reserve the spend journal${errno(cause)}`, { cause });
  } finally {
    try {
      unlinkSync(lock);
    } catch (cause) {
      // Keep the reservation error, in particular an equivocation, when cleanup also fails.
      if (completed) throw new GlauxError(`cannot remove the spend journal lock${errno(cause)}`, { cause });
    }
  }
}

// ---------------------------------------------------------------------------------------------------------------
// Results.
// ---------------------------------------------------------------------------------------------------------------

interface Leg {
  readonly role: "reserve" | "possession";
  readonly sig: PqSig;
}

function reportSigned(
  name: string, head: Readonly<Record<string, unknown>>, headText: readonly string[],
  outcome: { readonly journal: JournalStatus; readonly legs: readonly Leg[]; readonly result: Readonly<Record<string, unknown>> },
): Report {
  const status = outcome.result.callData === undefined ? "PARTIAL" : "COMPLETE";
  const signatures = outcome.legs.map(({ role, sig }) => ({ role, ...sig, pqSig: bytesToHex(encodePqSig(sig)) }));
  return {
    json: { ...head, ...outcome.result, status, journal: outcome.journal, signatures },
    text: [
      ...headText,
      ...signatures.map((s) => `signature ${s.role} ${s.index} pk ${s.pk} pqSig ${s.pqSig}`),
      ...Object.entries(outcome.result).map(([key, value]) => `${key} ${typeof value === "string" ? value : JSON.stringify(value)}`),
      `journal ${outcome.journal}`,
      `pq_recovery ${name}: ${status}`,
    ],
  };
}

function reportDigest(name: string, head: Readonly<Record<string, unknown>>, headText: readonly string[]): Report {
  return { json: { ...head, status: "DIGEST_ONLY" }, text: [...headText, `pq_recovery ${name}: DIGEST_ONLY`] };
}

/** `name value` for every field of a result whose value is text, a number or a boolean. */
function fieldLines(head: Readonly<Record<string, unknown>>): string[] {
  return Object.entries(head).filter(([, value]) => typeof value !== "object").map(([key, value]) => `${key} ${String(value)}`);
}

// ---------------------------------------------------------------------------------------------------------------
// The two reserve keys of migra and pq-spend.
// ---------------------------------------------------------------------------------------------------------------

const PAIR_FIELDS = ["indexA", "indexB", "pkA", "pkB"] as const;
const SIDES = [["A", "a"], ["B", "b"]] as const;

/** An existing signature: a `pqSig`, or a bare signature whose public value is in the input. */
function suppliedSignature(value: string, option: string, index: number, pk: Hex32 | undefined, pkName: string): PqSig {
  const hex = assertHex(value, option);
  const length = (hex.length - 2) / 2;
  if (length === SLH_SIG_LEN) {
    if (pk === undefined) throw new CodecError(`${pkName} is required with a bare signature`);
    return { index, pk, sig: hex };
  }
  if (length !== PQ_SIG_LEN) throw new CodecError(`${option} must be ${PQ_SIG_LEN} or ${SLH_SIG_LEN} bytes, got ${length}`);
  const decoded = decodePqSig(hex);
  if (decoded.index !== index) throw new SignerError(`${option} is for reserve slot ${decoded.index}, not ${index}`);
  if (pk !== undefined && decoded.pk !== pk) throw new SignerError(`${option} does not match ${pkName}`);
  return decoded;
}

/** Gather the signatures of both sides, making the ones whose key is given. */
function collectPair(
  input: Fields, values: OptionValues, digest: Hex32, reserve: Reserve, record: (path: string) => JournalStatus,
): { readonly journal: JournalStatus; readonly legs: readonly Leg[]; readonly pair?: PqPair } {
  const indexA = input.indexA === undefined ? undefined : slotIndex(input.indexA, "input.indexA");
  const indexB = input.indexB === undefined ? undefined : slotIndex(input.indexB, "input.indexB");
  if (indexA !== undefined && indexA === indexB) {
    throw new SignerError("indexA and indexB must be two different reserve slots");
  }
  const signing = SIDES.some(([, side]) => hasSecret(values, `-${side}`));
  const path = journalPath(values, signing);
  const sigs: PqSig[] = [];
  const keys: { readonly key: LoadedKey; readonly index: number }[] = [];
  try {
    for (const [label, side] of SIDES) {
      const supplied = text(values, `sig-${side}`);
      const secret = hasSecret(values, `-${side}`);
      const pkName = `input.pk${label}`;
      const publicKey = input[`pk${label}`];
      const pk = publicKey === undefined ? undefined : word(publicKey, pkName);
      if (supplied === undefined && !secret) continue;
      const index = label === "A" ? indexA : indexB;
      if (index === undefined) throw new CodecError(`input.index${label} is required for side ${label}`);
      const expected = reserve.keyIds[index] as Hex32;
      if (expected === ZERO_WORD) throw new SignerError(`reserve slot ${index} is empty`);
      if (supplied !== undefined) {
        const sig = suppliedSignature(supplied, `--sig-${side}`, index, pk, pkName);
        if (!verifyPqSig(digest, expected, sig)) {
          throw new SignerError(`--sig-${side} is not a signature of this digest by the key of reserve slot ${index}`);
        }
        sigs.push(sig);
      } else {
        const key = loadKey(values, `-${side}`);
        keys.push({ key, index });
        if (key.id !== expected) throw new SignerError(`the key of side ${label} is not the key of reserve slot ${index}`);
        if (pk !== undefined && key.pk !== pk) throw new SignerError(`the key of side ${label} does not match ${pkName}`);
      }
    }
    if (sigs.length + keys.length === 0) throw new SignerError("give a key or a signature for side A or side B, or --digest-only");
    // Every key and signature is checked and the position is reserved before the first signature is made.
    const journal = path !== undefined ? record(path) : signing ? "unsafe-none" : "not-needed";
    for (const { key, index } of keys) sigs.push(sign(key, index, digest));
    sigs.sort((left, right) => left.index - right.index);
    const legs = sigs.map((sig): Leg => ({ role: "reserve", sig }));
    const [a, b] = sigs;
    if (a === undefined || b === undefined) return { journal, legs };
    const pair = { a, b };
    if (!verifyPqPair(digest, reserve.keyIds, pair)) throw new SignerError("the two signatures are not a valid reserve pair");
    return { journal, legs, pair };
  } finally {
    for (const { key } of keys) key.secret.fill(0);
  }
}

// ---------------------------------------------------------------------------------------------------------------
// plan
// ---------------------------------------------------------------------------------------------------------------

/** The manifest reader takes chain ids as numbers. A value that a number cannot hold exactly is refused. */
function withNumbers(value: unknown): unknown {
  if (typeof value === "bigint") return Number(uint(value, 53, "options.trustedManifest: an integer"));
  if (Array.isArray(value)) return value.map(withNumbers);
  if (typeof value !== "object" || value === null) return value;
  return Object.fromEntries(Object.entries(value).map(([key, item]) => [key, withNumbers(item)]));
}

function planTarget(value: unknown, index: number): MultichainCopyStatus {
  const name = `targets[${index}]`;
  const target: Record<string, unknown> = { ...requireRecord(value, name) };
  target.chainId = uint(target.chainId, 256, `${name}.chainId`);
  for (const field of ["updateNonce", "pqEpoch", "moduleEpoch", "coreEpoch", "schemeEpoch"]) {
    if (target[field] !== undefined) target[field] = Number(uint(target[field], 32, `${name}.${field}`));
  }
  // The planner checks every other field, and refuses unknown ones.
  return target as unknown as MultichainCopyStatus;
}

function plan(input: Fields): Report {
  requireKnownFields(input, ["descriptor", "targets", "options"], "input", "a plan request");
  const options: Record<string, unknown> = { ...requireRecord(input.options === undefined ? {} : input.options, "options") };
  if (options.now !== undefined) options.now = uint(options.now, 40, "options.now");
  if (options.trustedManifest !== undefined) {
    const value = options.trustedManifest;
    const name = "options.trustedManifest";
    const manifest = typeof value === "string" ? parseInputJson(value, name) : value;
    options.trustedManifest = withNumbers(requireRecord(manifest, name));
  }
  const { account, targets } = planMultichainFanout(
    input.descriptor as RecoveryDescriptor, list(input.targets, "targets").map(planTarget),
    options as unknown as MultichainFanoutOptions,
  );
  return {
    json: { status: "PLANNED", account, targets: targets.map((target) => ({ ...target, chainId: target.chainId.toString() })) },
    text: [
      `account ${account}`,
      ...targets.flatMap((target) => [
        `chain ${target.chainId}: ${target.status}, ${target.actions.length} calls`,
        ...(target.status === "diverged" ? [`  ${target.reason}`] : []),
        ...target.actions.map(({ kind, to, calldata }, index) =>
          `  ${index + 1}. ${kind} to ${to}, ${(calldata.length - 2) / 2} bytes, selector ${calldata.slice(0, 10)}`),
      ]),
      "pq_recovery plan: PLANNED",
    ],
  };
}

// ---------------------------------------------------------------------------------------------------------------
// pq-cert
// ---------------------------------------------------------------------------------------------------------------

/** The classical opening that a certificate travels with outside PQ mode. */
function readHashOpening(opening: Fields, reserve: Reserve): HashOpening {
  requireKnownFields(opening, ["n", "slotHashes", "pqEpoch", "keyIds", "salt"], "input.opening", "a hash opening");
  const result: HashOpening = {
    n: Number(uint(opening.n, 8, "input.opening.n")),
    slotHashes: list(opening.slotHashes, "input.opening.slotHashes").map((item, i) => word(item, `input.opening.slotHashes[${i}]`)),
    pqEpoch: reserve.pqEpoch, keyIds: reserve.keyIds, salt: word(opening.salt, "input.opening.salt"),
  };
  encodeHashOpening(result);
  return result;
}

function pqCert(input: Fields, values: OptionValues): Report {
  requireKnownFields(input, ["account", "modePq", "opening", "newKeyIds", "signerIndex", "signatures"], "input", "a certificate request");
  const account = requireAddress(input.account, "input.account");
  const { modePq } = input;
  if (typeof modePq !== "boolean") throw new CodecError("input.modePq must be a boolean");
  const rawOpening = requireRecord(input.opening, "input.opening");
  const reserve = modePq ? readPqReserve(rawOpening, "input.opening") : readReserve(rawOpening, "input.opening");
  const hashOpening = modePq ? undefined : readHashOpening(rawOpening, reserve);
  if (BigInt(reserve.pqEpoch) >= EPOCH_MAX) throw new CommitmentError("the last PQ epoch has no next certificate");
  const newKeyIds = reserveKeyIds(input.newKeyIds, "input.newKeyIds");
  const newPqEpoch = reserve.pqEpoch + 1;
  const newPqRoot = pqRoot(newPqEpoch, newKeyIds);
  const digest = pqcertDigest(account, reserve.root, newPqRoot);
  const possession = maskPositions(newKeyMask(reserve.keyIds, newKeyIds)).map((index) => {
    const id = newKeyIds[index] as Hex32;
    return { index, id, digest: pqcertkeyDigest(account, reserve.root, newPqRoot, index, id) };
  });
  const head = {
    account, modePq, digest, oldPqRoot: reserve.root, newPqEpoch, newPqRoot,
    ...(hashOpening === undefined ? {} : { commitment: hashOpeningCommitment(hashOpening) }),
    possessionDigests: possession.map(({ index, digest: message }) => ({ index, digest: message })),
  };
  const headText = [
    ...fieldLines(head), ...possession.map(({ index, digest: message }) => `possession digest ${index} ${message}`),
  ];
  if (values["digest-only"] === true) return reportDigest("pq-cert", head, headText);

  /** A key signs the certificate from the current reserve, or proves its possession when the certificate adds it. */
  const seatOf = (id: Hex32): { readonly role: Leg["role"]; readonly index: number; readonly message: Hex32 } => {
    const index = reserve.keyIds.indexOf(id);
    if (index >= 0) return { role: "reserve", index, message: digest };
    const added = possession.find((item) => item.id === id);
    if (added === undefined) throw new SignerError("a key is neither in the current reserve nor added by the certificate");
    return { role: "possession", index: added.index, message: added.digest };
  };
  const legs: Leg[] = [];
  const requireFree = (role: Leg["role"], index: number): void => {
    if (legs.some((leg) => leg.role === role && leg.sig.index === index)) {
      throw new SignerError(`the ${role} signature of slot ${index} is given twice`);
    }
    if (role === "reserve" && legs.filter((leg) => leg.role === "reserve").length >= 2) {
      throw new SignerError("a certificate carries exactly two reserve signatures");
    }
  };
  const signing = hasSecret(values, "");
  const path = journalPath(values, signing);
  const signerIndex = input.signerIndex === undefined ? undefined : slotIndex(input.signerIndex, "input.signerIndex");
  list(input.signatures === undefined ? [] : input.signatures, "input.signatures").forEach((item, position) => {
    const name = `input.signatures[${position}]`;
    const sig = decodePqSig(assertHex(item, name, PQ_SIG_LEN));
    const id = keyId(sig.pk);
    const seat = seatOf(id);
    if (sig.index !== seat.index || !verifyPqSig(seat.message, id, sig)) {
      throw new SignerError(`${name} does not verify for this certificate`);
    }
    requireFree(seat.role, seat.index);
    legs.push({ role: seat.role, sig });
  });
  if (!signing && legs.length === 0) throw new SignerError("give --sk-env, --sk-file or input.signatures, or --digest-only");

  const record = (file: string): JournalStatus =>
    reserveRecord(file, { kind: "pqCert", account, oldPqRoot: reserve.root, payloadHash: digest });
  let journal: JournalStatus;
  if (signing) {
    const key = loadKey(values, "");
    try {
      const seat = seatOf(key.id);
      if (signerIndex !== undefined && signerIndex !== seat.index) {
        throw new SignerError(`the key belongs to slot ${seat.index}, not to input.signerIndex`);
      }
      requireFree(seat.role, seat.index);
      // Both kinds of signature belong to one certificate, so both reserve the same position.
      journal = path === undefined ? "unsafe-none" : record(path);
      legs.push({ role: seat.role, sig: sign(key, seat.index, seat.message) });
    } finally {
      key.secret.fill(0);
    }
  } else {
    journal = path === undefined ? "not-needed" : record(path);
  }

  const ordered = (role: Leg["role"]): PqSig[] =>
    legs.filter((leg) => leg.role === role).map((leg) => leg.sig).sort((left, right) => left.index - right.index);
  const proofs = ordered("possession");
  const [a, b] = ordered("reserve");
  if (a === undefined || b === undefined || proofs.length !== possession.length) {
    const missing = {
      reserveSignatures: 2 - ordered("reserve").length,
      possessionProofs: possession.map(({ index }) => index).filter((index) => !proofs.some((proof) => proof.index === index)),
    };
    return reportSigned("pq-cert", head, headText, { journal, legs, result: { missing } });
  }
  const pair = { a, b };
  if (!verifyPqPair(digest, reserve.keyIds, pair)) throw new SignerError("the two signatures are not a valid reserve pair");
  const certificate: PqCertificate = {
    opening: { pqEpoch: reserve.pqEpoch, keyIds: reserve.keyIds }, newKeyIds, pair, proofs,
  };
  const callData = hashOpening === undefined
    ? encodePqCertCalldata({ modePq: true, certificates: [certificate] })
    : encodePqCertCalldata({ modePq: false, certificates: [{ opening: hashOpening, newKeyIds, pair, proofs }] });
  return reportSigned("pq-cert", head, headText, { journal, legs, result: {
    // The form that a recovery descriptor and the certificates of migra carry, whatever the mode of the account.
    certificate: bytesToHex(encodePqCertificate(certificate)), callData: bytesToHex(callData),
  } });
}

// ---------------------------------------------------------------------------------------------------------------
// migra
// ---------------------------------------------------------------------------------------------------------------

/** Certificates bundled with MIGRA: each one must verify and lead to the next reserve, the last to `reserve`. */
function readBundle(value: unknown, account: Address, reserve: Reserve): PqCertificate[] {
  const items = list(value === undefined ? [] : value, "input.certificates");
  if (items.length > CERTIFICATES_MAX) throw new CodecError(`input.certificates must have at most ${CERTIFICATES_MAX} entries`);
  const certificates = items.map((item, index) => decodePqCertificate(assertHex(item, `input.certificates[${index}]`)));
  certificates.forEach(({ opening, newKeyIds, pair, proofs }, index) => {
    const name = `input.certificates[${index}]`;
    const next = certificates[index + 1]?.opening ?? reserve;
    if (next.pqEpoch !== opening.pqEpoch + 1 || next.keyIds.some((id, slot) => id !== newKeyIds[slot])) {
      throw new CommitmentError(`${name} does not lead to the reserve that follows it`);
    }
    reserveKeyIds(newKeyIds, `${name}.newKeyIds`);
    const oldKeyIds = reserveKeyIds(opening.keyIds, `${name}.opening.keyIds`);
    const oldRoot = pqRoot(opening.pqEpoch, oldKeyIds);
    const newRoot = pqRoot(next.pqEpoch, next.keyIds);
    const proven = proofs.every((proof) => {
      const id = newKeyIds[proof.index] as Hex32;
      return verifyPqSig(pqcertkeyDigest(account, oldRoot, newRoot, proof.index, id), id, proof);
    });
    if (!proven || !verifyPqPair(pqcertDigest(account, oldRoot, newRoot), oldKeyIds, pair)) {
      throw new CommitmentError(`${name} has a signature that does not verify for this account`);
    }
  });
  return certificates;
}

function migra(input: Fields, values: OptionValues): Report {
  requireKnownFields(input, ["account", "opening", "module", "moduleCodeHash", "initPolicyHash", "certificates", ...PAIR_FIELDS],
    "input", "a migration request");
  const account = requireAddress(input.account, "input.account");
  const reserve = readPqReserve(input.opening, "input.opening");
  const triple = {
    module: requireAddress(input.module, "input.module"),
    moduleCodeHash: word(input.moduleCodeHash, "input.moduleCodeHash"),
    initPolicyHash: word(input.initPolicyHash, "input.initPolicyHash"),
  };
  assertModuleTriple(triple);
  const certificates = readBundle(input.certificates, account, reserve);
  const digest = migraDigest(account, reserve.root, triple.module, triple.moduleCodeHash, triple.initPolicyHash);
  const head = { account, digest, pqEpoch: reserve.pqEpoch, pqRoot: reserve.root, ...triple, certificateCount: certificates.length };
  const headText = fieldLines(head);
  if (values["digest-only"] === true) return reportDigest("migra", head, headText);

  const { journal, legs, pair } = collectPair(input, values, digest, reserve, (path) =>
    reserveRecord(path, { kind: "migra", account, pqRoot: reserve.root, payloadHash: digest }));
  const result = pair === undefined ? {} : { callData: bytesToHex(encodeMigraCalldata({
    certificates, opening: { pqEpoch: reserve.pqEpoch, keyIds: reserve.keyIds }, ...triple, pair,
  })) };
  return reportSigned("migra", head, headText, { journal, legs, result });
}

// ---------------------------------------------------------------------------------------------------------------
// pq-spend
// ---------------------------------------------------------------------------------------------------------------

/** Read the calls and return them as decoded from their wire form: the summary shows what the account will run. */
function readCallList(value: unknown): DecodedCall[] {
  const calls = list(value, "input.calls").map((item, index) => {
    const name = `input.calls[${index}]`;
    const call = requireRecord(item, name);
    requireKnownFields(call, ["to", "value", "minCallGas", "data"], name, "a call");
    return {
      to: requireAddress(call.to, `${name}.to`), value: uint(call.value, 256, `${name}.value`),
      minCallGas: uint(call.minCallGas, 32, `${name}.minCallGas`), data: assertHex(call.data, `${name}.data`),
    };
  });
  return decodeCalls(encodeCalls(calls));
}

function pqSpend(input: Fields, values: OptionValues): Report {
  requireKnownFields(input, ["account", "chainId", "opening", "nonce", "validUntil", "calls", ...PAIR_FIELDS], "input", "a spend request");
  const account = requireAddress(input.account, "input.account");
  const chainId = requireChainId(uint(input.chainId, 256, "input.chainId"), "input.chainId");
  const reserve = readPqReserve(input.opening, "input.opening");
  const nonce = uint(input.nonce, 64, "input.nonce");
  if (nonce >= NONCE_MAX) throw new CodecError("input.nonce is above the last nonce of an account");
  const validUntil = requireValidUntil(uint(input.validUntil, 40, "input.validUntil"), "input.validUntil");
  const calls = readCallList(input.calls);
  const hash = callsHash(calls);
  const digest = pqspendDigest(account, reserve.root, chainId, nonce, validUntil, hash);
  const decodedCalls = calls.map(({ to, value, minCallGas, data }, index) => ({
    index, to, valueWei: value.toString(), selector: data.length >= 10 ? data.slice(0, 10) : "0x",
    dataLength: (data.length - 2) / 2, minCallGas, data,
  }));
  const head = {
    account, digest, chainId: chainId.toString(), nonce: nonce.toString(), validUntil: validUntil.toString(),
    validUntilUtc: new Date(Number(validUntil) * 1000).toISOString(), pqRoot: reserve.root, callsHash: hash, decodedCalls,
  };
  const headText = [
    ...fieldLines(head),
    ...decodedCalls.map((call) => `call ${call.index} to ${call.to} value ${call.valueWei} wei selector ${call.selector} ` +
      `calldata ${call.dataLength} bytes minCallGas ${call.minCallGas}`),
  ];
  if (values["digest-only"] === true) return reportDigest("pq-spend", head, headText);

  const { journal, legs, pair } = collectPair(input, values, digest, reserve, (path) =>
    reserveSpend(path, `${account}:${chainId}:${nonce}`, digest));
  const result = pair === undefined ? {} : { callData: bytesToHex(encodePqSpendCalldata({
    validUntil, opening: { pqEpoch: reserve.pqEpoch, keyIds: reserve.keyIds }, pair, calls,
  })) };
  return reportSigned("pq-spend", head, headText, { journal, legs, result });
}

// ---------------------------------------------------------------------------------------------------------------
// Dispatch.
// ---------------------------------------------------------------------------------------------------------------

const COMMON_OPTIONS = ["json", "help"];
const SIGN_OPTIONS = [...COMMON_OPTIONS, "digest-only", "journal", "unsafe-no-journal"];
const PAIR_OPTIONS = [...SIGN_OPTIONS, "sk-env-a", "sk-file-a", "sig-a", "sk-env-b", "sk-file-b", "sig-b"];
const COMMANDS: ReadonlyMap<string, Command> = new Map<string, Command>([
  ["plan", { options: COMMON_OPTIONS, run: plan }],
  ["pq-cert", { options: [...SIGN_OPTIONS, "sk-env", "sk-file"], run: pqCert }],
  ["migra", { options: PAIR_OPTIONS, run: migra }],
  ["pq-spend", { options: PAIR_OPTIONS, run: pqSpend }],
]);

function diagnostic(error: unknown): string {
  const message = error instanceof GlauxError ? error.message : "cannot complete pq-recovery";
  if (/ has an unknown field:| is not a field of | is not a (?:role|pin) of the deployment$/.test(message)) {
    return "the JSON input contains an unknown field";
  }
  return message.replace(URL_TEXT, "[redacted URL]").replace(LONG_HEX, "[redacted]")
    .replace(/\bmanifest\.chains\.[a-z0-9_-]+/g, "manifest.chains.<network>")
    .replace(/[\u0000-\u001f\u007f-\u009f\u2028\u2029]/g, " ");
}

/** Run `pq-recovery` with the arguments after its name and return the exit code. */
export async function pqRecovery(argv: readonly string[], jsonLine: (value: unknown) => string): Promise<number> {
  const wantsJson = optionArguments(argv).includes("--json");
  const printHelp = (): number => {
    console.log(wantsJson ? jsonLine({ help }) : help);
    return 0;
  };
  try {
    const [name = "", ...rest] = argv;
    if (name === "--help" || name === "-h" || name === "--json") {
      const { values, positionals } = parseCommandLine(argv, COMMON_OPTIONS);
      if (values.help === true && positionals.length === 0) return printHelp();
    }
    const command = COMMANDS.get(name);
    if (command === undefined) throw new CodecError("expected a pq-recovery subcommand: plan, pq-cert, migra or pq-spend");
    const { values, positionals } = parseCommandLine(rest, command.options);
    checkConflicts(values);
    if (values.help === true) {
      if (positionals.length !== 0) throw new CodecError("--help takes no input path");
      return printHelp();
    }
    const [path] = positionals;
    if (path === undefined || path === "" || path.includes("\0") || positionals.length !== 1) {
      throw new CodecError("supply exactly one input: <input.json|->");
    }
    const report = command.run(await readInput(path), values);
    console.log(values.json === true ? jsonLine(report.json) : report.text.join("\n"));
    return 0;
  } catch (error) {
    const conflict = error instanceof EquivocationError;
    const status = conflict ? "EQUIVOCATION" : "ERROR";
    const message = diagnostic(error);
    if (wantsJson) console.log(jsonLine({ status, error: message }));
    else console.error(`pq_recovery: ${status} (${message})`);
    return conflict ? 1 : 2;
  }
}
