// SPDX-License-Identifier: MIT

/**
 * A small ERC-4337 bundler client over JSON-RPC and `fetch`, for EntryPoint v0.7.
 *
 * The bundler is not trusted: every answer is checked for its shape, and with `chainId` the hash of an operation is
 * compared with the one computed here. Error diagnostics redact the configured endpoint and credentials.
 */

import {
  type Address,
  type Hex,
  type Hex32,
  type UintLike,
  ADDRESS_LENGTH,
  WORD_LENGTH,
} from "../bytes.js";
import { ENTRYPOINT } from "../constants.js";
import type { Eip5792Log } from "../eip5792.js";
import { computeUserOpHash, encodeUserOpForBundlerRpc } from "../erc4337.js";
import { CodecError, GlauxError } from "../errors.js";
import { readPlainArray, readPlainObject } from "../strict.js";
import {
  type Fields,
  type Mutable,
  requireChainId,
  requireRecord,
  rpcData,
} from "../support.js";
import {
  type GlauxUserOperationInput,
  type GlauxViemUserOperation,
  type GlauxViemUserOperationDraft,
  anyCaseHex,
  packUserOperation,
  readQuantity,
  snapshotRecord,
} from "./userOperation.js";

// ---------------------------------------------------------------------------------------------------------------
// Errors.
// ---------------------------------------------------------------------------------------------------------------

/**
 * Where a bundler request failed.
 *
 *   - `network`: the request did not complete.
 *   - `timeout`: no answer, or no receipt, in time.
 *   - `http`: an HTTP status that is not a success. `status` holds it.
 *   - `rpc`: the bundler answered a JSON-RPC error. `rpcCode` and redacted `rpcData` describe it.
 *   - `response`: the answer is not what the method answers.
 */
export type GlauxBundlerErrorKind = "network" | "timeout" | "http" | "rpc" | "response";

interface BundlerErrorDetails {
  readonly status?: number;
  readonly rpcCode?: number;
  readonly rpcData?: unknown;
  readonly cause?: unknown;
}

/** A failed bundler request. Its `code` is `"BUNDLER"` and `kind` says where it failed. */
export class GlauxBundlerError extends GlauxError {
  readonly kind: GlauxBundlerErrorKind;
  /** The JSON-RPC method of the request. */
  readonly method: string;
  readonly status: number | undefined;
  readonly rpcCode: number | undefined;
  readonly rpcData: unknown;

  constructor(kind: GlauxBundlerErrorKind, method: string, message: string, details: BundlerErrorDetails = {}) {
    super(message, details.cause === undefined ? undefined : { cause: details.cause }, "BUNDLER");
    this.name = "GlauxBundlerError";
    this.kind = kind;
    this.method = method;
    this.status = details.status;
    this.rpcCode = details.rpcCode;
    this.rpcData = details.rpcData;
  }
}

/** True for a failure that the same request can get past later. */
function isTransient(error: unknown): boolean {
  if (!(error instanceof GlauxBundlerError)) {
    return false;
  }
  const { kind, status = 0 } = error;
  return kind === "network" || kind === "timeout" || (kind === "http" && (status >= 500 || status === 429 || status === 408));
}

// ---------------------------------------------------------------------------------------------------------------
// Types.
// ---------------------------------------------------------------------------------------------------------------

/** The part of a `fetch` response that the client reads. */
export interface GlauxFetchResponse {
  readonly ok: boolean;
  readonly status: number;
  readonly headers?: { get(name: string): string | null };
  readonly body?: {
    cancel(): Promise<void>;
    getReader(): {
      read(): Promise<{ readonly done: boolean; readonly value?: Uint8Array | undefined }>;
      cancel(): Promise<void>;
      releaseLock(): void;
    };
  } | null;
  text(): Promise<string>;
}

/** The request options that the client gives to `fetch`. */
export interface GlauxFetchInit {
  readonly method: "POST";
  readonly headers: Record<string, string>;
  readonly body: string;
  /** An `AbortSignal`, untyped so that the declarations need neither the DOM nor the Node.js types. */
  readonly signal?: any;
}

/** A `fetch` function. The global `fetch` of Node.js and of browsers is one. */
export type GlauxFetch = (url: string, init: GlauxFetchInit) => Promise<GlauxFetchResponse>;

/** Options of `createGlauxBundlerClient`. */
export interface GlauxBundlerClientOptions {
  /** The HTTP or HTTPS endpoint of the bundler. */
  readonly url: string;
  /** The expected network, checked before typed RPC calls. It also enables local user operation hash checks. */
  readonly chainId?: UintLike;
  /** It defaults to the global `fetch`. */
  readonly fetch?: GlauxFetch;
  /** Headers added to every request. */
  readonly headers?: Readonly<Record<string, string>>;
  /** Milliseconds a request may take, body included. It defaults to 10,000. */
  readonly timeoutMs?: number;
}

/**
 * The answer of `eth_estimateUserOperationGas`. Spread it over the operation that was estimated.
 *
 * Every quantity is below `2 ** 64`. The bundler still chooses these numbers: the account refuses to sign an
 * unsponsored operation that they let pay more than its `maxOperationFeeWei`.
 */
export interface GlauxUserOperationGasEstimate {
  readonly preVerificationGas: bigint;
  readonly verificationGasLimit: bigint;
  readonly callGasLimit: bigint;
  readonly paymasterVerificationGasLimit?: bigint;
  readonly paymasterPostOpGasLimit?: bigint;
}

/** The answer of `eth_getUserOperationByHash`. The transaction fields are absent until the operation is mined. */
export interface GlauxUserOperationByHash {
  readonly userOperation: GlauxViemUserOperation;
  readonly entryPoint: Address;
  readonly transactionHash?: Hex32;
  readonly blockHash?: Hex32;
  readonly blockNumber?: bigint;
}

/** The answer of `eth_getUserOperationReceipt`. */
export interface GlauxUserOperationReceipt {
  readonly userOpHash: Hex32;
  readonly entryPoint?: Address;
  readonly sender: Address;
  readonly nonce: bigint;
  readonly paymaster?: Address;
  readonly actualGasCost: bigint;
  readonly actualGasUsed: bigint;
  /** False when the operation is on the chain and its execution reverted. */
  readonly success: boolean;
  readonly reason?: string;
  /** The logs of the operation. */
  readonly logs: readonly Eip5792Log[];
  /** The transaction that holds the operation. */
  readonly receipt: {
    readonly transactionHash: Hex32;
    readonly blockHash: Hex32;
    readonly blockNumber: bigint;
  };
}

/** Parameters of `waitForUserOperationReceipt`. */
export interface WaitForUserOperationReceiptParams {
  readonly hash: Hex32;
  /** Milliseconds to wait for the receipt. It defaults to 120,000. */
  readonly timeoutMs?: number;
  /** Milliseconds between two requests. It defaults to 1,000. */
  readonly pollingIntervalMs?: number;
}

/** A bundler client. Its methods need no `this` and may be destructured. */
export interface GlauxBundlerClient {
  /** Any JSON-RPC request. The result is returned as the bundler gave it. */
  request(args: { readonly method: string; readonly params?: readonly unknown[] }): Promise<unknown>;
  /** `eth_supportedEntryPoints`, in lowercase. */
  getSupportedEntryPoints(): Promise<readonly Address[]>;
  /** `eth_estimateUserOperationGas`. Give the operation the stub signature of the account. */
  estimateUserOperationGas(
    userOperation: GlauxUserOperationInput<GlauxViemUserOperationDraft>,
  ): Promise<GlauxUserOperationGasEstimate>;
  /**
   * `eth_sendUserOperation`: submit a signed operation and answer its hash.
   *
   * After a `network`, `timeout`, `http` or `response` error the bundler may still have accepted the operation. Look
   * its hash up before signing another one.
   */
  sendUserOperation(userOperation: GlauxUserOperationInput): Promise<Hex32>;
  /** `eth_getUserOperationByHash`, or `undefined` when the bundler does not know the operation. */
  getUserOperation(params: { readonly hash: Hex32 }): Promise<GlauxUserOperationByHash | undefined>;
  /** `eth_getUserOperationReceipt`, or `undefined` while the operation is not mined. */
  getUserOperationReceipt(params: { readonly hash: Hex32 }): Promise<GlauxUserOperationReceipt | undefined>;
  /**
   * Poll `eth_getUserOperationReceipt` until it answers a receipt. A network failure, a request that times out and
   * an HTTP 408, 429 or 5xx are retried until `timeoutMs`. Any other failure is thrown at once. Check `success`: the
   * receipt of an operation that reverted is returned as well.
   */
  waitForUserOperationReceipt(params: WaitForUserOperationReceiptParams): Promise<GlauxUserOperationReceipt>;
}

// ---------------------------------------------------------------------------------------------------------------
// The runtime.
// ---------------------------------------------------------------------------------------------------------------

/** The globals the client uses, which Node.js and browsers share. */
interface RequestSignal {
  readonly aborted: boolean;
  addEventListener(type: "abort", handler: () => void): void;
  removeEventListener(type: "abort", handler: () => void): void;
}

interface Runtime {
  readonly fetch?: GlauxFetch;
  readonly AbortController: new () => { readonly signal: RequestSignal; abort(): void };
  readonly performance: { now(): number };
  readonly TextEncoder: new () => { encode(value: string): Uint8Array };
  readonly TextDecoder: new (label: string, options: { fatal: boolean }) => {
    decode(input?: Uint8Array, options?: { stream: boolean }): string;
  };
  readonly URL: new (input: string) => {
    readonly href: string;
    readonly origin: string;
    readonly username: string;
    readonly password: string;
    readonly pathname: string;
    readonly hash: string;
    readonly search: string;
    readonly searchParams: { forEach(callback: (value: string, key: string) => void): void };
  };
  setTimeout(handler: () => void, milliseconds: number): unknown;
  clearTimeout(timer: unknown): void;
}

const runtime = globalThis as unknown as Runtime;

/** The largest delay `setTimeout` takes: a longer one would fire at once. */
const DELAY_MAX = 0x7fff_ffff;
const MAX_RESPONSE_BYTES = 4 * 1024 * 1024;
const JSON_MEDIA_TYPE = /^application\/(?:json|json-rpc|[^\s/;]+\+json)$/i;

function requireDelay(value: unknown, fallback: number, name: string): number {
  if (value === undefined) {
    return fallback;
  }
  if (typeof value !== "number" || !Number.isInteger(value) || value < 1 || value > DELAY_MAX) {
    throw new CodecError(`${name} must be a whole number of milliseconds from 1 to ${DELAY_MAX}`);
  }
  return value;
}

/** Run a task that may ignore its abort signal, and give up on it after `milliseconds`. */
async function withTimeout<T>(
  milliseconds: number,
  run: (signal: RequestSignal) => Promise<T>,
  expired: () => Error,
): Promise<T> {
  const controller = new runtime.AbortController();
  const deadline = runtime.performance.now() + milliseconds;
  let timer: unknown;
  const expiry = new Promise<never>((_, reject) => {
    timer = runtime.setTimeout(() => {
      reject(expired());
      controller.abort();
    }, milliseconds);
  });
  try {
    const result = await Promise.race([run(controller.signal), expiry]);
    if (runtime.performance.now() >= deadline) {
      controller.abort();
      throw expired();
    }
    return result;
  } finally {
    runtime.clearTimeout(timer);
  }
}

function cancelBody(body: { cancel(): Promise<void> } | null | undefined): void {
  try {
    void body?.cancel().catch(() => undefined);
  } catch {
    // A custom transport's cancellation cannot replace the original request failure.
  }
}

async function readResponseText(
  response: GlauxFetchResponse,
  signal: RequestSignal,
  invalid: (detail: string) => GlauxBundlerError,
): Promise<string> {
  const contentType = response.headers?.get("content-type");
  const mediaType = contentType?.split(";", 1)[0]?.trim();
  if (mediaType !== undefined && !JSON_MEDIA_TYPE.test(mediaType)) {
    cancelBody(response.body);
    throw invalid("a non-JSON content type");
  }
  const contentLength = response.headers?.get("content-length");
  if (contentLength != null && Number(contentLength) > MAX_RESPONSE_BYTES) {
    cancelBody(response.body);
    throw invalid(`a body larger than ${MAX_RESPONSE_BYTES} bytes`);
  }
  if (response.body == null) {
    const body = await response.text();
    if (body.length > MAX_RESPONSE_BYTES || new runtime.TextEncoder().encode(body).length > MAX_RESPONSE_BYTES) {
      throw invalid(`a body larger than ${MAX_RESPONSE_BYTES} bytes`);
    }
    return body;
  }

  const reader = response.body.getReader();
  const abort = (): void => cancelBody(reader);
  signal.addEventListener("abort", abort);
  const decoder = new runtime.TextDecoder("utf-8", { fatal: true });
  const decode = (value?: Uint8Array): string => {
    try {
      return decoder.decode(value, { stream: value !== undefined });
    } catch {
      throw invalid("an invalid UTF-8 body");
    }
  };
  let bytes = 0;
  let text = "";
  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) {
        return text + decode();
      }
      if (value === undefined) {
        throw invalid("an invalid body stream");
      }
      bytes += value.byteLength;
      if (bytes > MAX_RESPONSE_BYTES) {
        throw invalid(`a body larger than ${MAX_RESPONSE_BYTES} bytes`);
      }
      text += decode(value);
    }
  } catch (error) {
    abort();
    throw error;
  } finally {
    signal.removeEventListener("abort", abort);
    reader.releaseLock();
  }
}

// ---------------------------------------------------------------------------------------------------------------
// Answers.
// ---------------------------------------------------------------------------------------------------------------

/** Read an answer: what a reader refuses becomes a `response` error that names the method. */
function parse<T>(method: string, read: () => T): T {
  try {
    return read();
  } catch (cause) {
    const detail = cause instanceof Error ? cause.message : String(cause);
    throw new GlauxBundlerError("response", method, `${method} gave a malformed answer: ${detail}`, { cause });
  }
}

function isAbsent(value: unknown): value is undefined | null {
  return value === undefined || value === null;
}

function data(value: unknown, name: string, length?: number): Hex {
  const hex = rpcData(value, name);
  if (length !== undefined && hex.length !== 2 + 2 * length) {
    throw new CodecError(`${name} must be ${length} bytes`);
  }
  return hex;
}

function list(value: unknown, name: string): readonly unknown[] {
  if (!Array.isArray(value)) {
    throw new CodecError(`${name} must be an array`);
  }
  return value as readonly unknown[];
}

function requirePinnedEntryPoint(value: unknown): Address {
  const entryPoint = data(value, "entryPoint", ADDRESS_LENGTH);
  if (entryPoint !== ENTRYPOINT) {
    throw new CodecError(`entryPoint must be ${ENTRYPOINT}`);
  }
  return entryPoint;
}

/**
 * The width of an estimated gas quantity. Gas is a `uint64` in every EVM client, so a larger estimate is not one that
 * a block could hold: it is refused instead of being spread over the operation to sign. This bounds the shape of an
 * answer only. What an operation may pay is bounded by `maxOperationFeeWei` of the account.
 */
const ESTIMATE_GAS_BITS = 64;

function readEstimate(value: unknown, sponsored: boolean): GlauxUserOperationGasEstimate {
  const fields = requireRecord(value, "the estimate");
  const estimate: Mutable<GlauxUserOperationGasEstimate> = {
    preVerificationGas: readQuantity(fields["preVerificationGas"], ESTIMATE_GAS_BITS, "preVerificationGas"),
    verificationGasLimit: readQuantity(fields["verificationGasLimit"], ESTIMATE_GAS_BITS, "verificationGasLimit"),
    callGasLimit: readQuantity(fields["callGasLimit"], ESTIMATE_GAS_BITS, "callGasLimit"),
  };
  for (const field of ["paymasterVerificationGasLimit", "paymasterPostOpGasLimit"] as const) {
    if (!isAbsent(fields[field])) {
      const limit = readQuantity(fields[field], ESTIMATE_GAS_BITS, field);
      if (sponsored) {
        estimate[field] = limit;
      } else if (limit !== 0n) {
        throw new CodecError(`${field} requires a paymaster`);
      }
    }
  }
  return estimate;
}

function readUserOperationFields(fields: Fields): GlauxViemUserOperation {
  const operation: Mutable<GlauxViemUserOperation> = {
    sender: data(fields["sender"], "sender", ADDRESS_LENGTH),
    nonce: readQuantity(fields["nonce"], 256, "nonce"),
    callData: data(fields["callData"], "callData"),
    callGasLimit: readQuantity(fields["callGasLimit"], 128, "callGasLimit"),
    verificationGasLimit: readQuantity(fields["verificationGasLimit"], 128, "verificationGasLimit"),
    preVerificationGas: readQuantity(fields["preVerificationGas"], 256, "preVerificationGas"),
    maxFeePerGas: readQuantity(fields["maxFeePerGas"], 128, "maxFeePerGas"),
    maxPriorityFeePerGas: readQuantity(fields["maxPriorityFeePerGas"], 128, "maxPriorityFeePerGas"),
    signature: data(fields["signature"], "signature"),
  };
  for (const field of ["factory", "paymaster"] as const) {
    if (!isAbsent(fields[field])) {
      operation[field] = data(fields[field], field, ADDRESS_LENGTH);
    }
  }
  for (const field of ["factoryData", "paymasterData"] as const) {
    if (!isAbsent(fields[field])) {
      operation[field] = data(fields[field], field);
    }
  }
  for (const field of ["paymasterVerificationGasLimit", "paymasterPostOpGasLimit"] as const) {
    if (!isAbsent(fields[field])) {
      operation[field] = readQuantity(fields[field], 128, field);
    }
  }
  return operation;
}

function readByHash(value: unknown, hash: Hex32, chainId: bigint | undefined): GlauxUserOperationByHash {
  const fields = requireRecord(value, "the answer");
  const rawOperation = requireRecord(fields["userOperation"], "userOperation");
  if (!isAbsent(rawOperation["accountGasLimits"])) {
    throw new CodecError("userOperation must use the unpacked RPC form");
  }
  const userOperation = readUserOperationFields(rawOperation);
  const packed = packUserOperation({
    ...userOperation,
    gasFees: rawOperation["gasFees"] ?? undefined,
    initCode: rawOperation["initCode"] ?? undefined,
    paymasterAndData: rawOperation["paymasterAndData"] ?? undefined,
    authorization: rawOperation["authorization"],
    eip7702Auth: rawOperation["eip7702Auth"],
  }, "userOperation", "refuse");
  const result: Mutable<GlauxUserOperationByHash> = {
    userOperation,
    entryPoint: requirePinnedEntryPoint(fields["entryPoint"]),
  };
  if (chainId !== undefined && computeUserOpHash(packed, chainId) !== hash) {
    throw new CodecError("the operation does not have the requested hash");
  }
  for (const field of ["transactionHash", "blockHash"] as const) {
    if (!isAbsent(fields[field])) {
      result[field] = data(fields[field], field, WORD_LENGTH);
    }
  }
  if (!isAbsent(fields["blockNumber"])) {
    result.blockNumber = readQuantity(fields["blockNumber"], 256, "blockNumber");
  }
  const inclusionFields = [result.transactionHash, result.blockHash, result.blockNumber];
  if (inclusionFields.some((field) => field !== undefined) && inclusionFields.some((field) => field === undefined)) {
    throw new CodecError("transactionHash, blockHash and blockNumber must be present together");
  }
  return result;
}

function readReceipt(value: unknown, hash: Hex32): GlauxUserOperationReceipt {
  const fields = requireRecord(value, "the receipt");
  if (data(fields["userOpHash"], "userOpHash", WORD_LENGTH) !== hash) {
    throw new CodecError("the receipt is of another operation");
  }
  const success = fields["success"];
  if (typeof success !== "boolean") {
    throw new CodecError("success must be a boolean");
  }
  const transaction = requireRecord(fields["receipt"], "receipt");
  const transactionHash = data(transaction["transactionHash"], "receipt.transactionHash", WORD_LENGTH);
  const blockHash = data(transaction["blockHash"], "receipt.blockHash", WORD_LENGTH);
  const blockNumber = readQuantity(transaction["blockNumber"], 256, "receipt.blockNumber");
  if (transaction["status"] !== undefined && transaction["status"] !== "0x1") {
    throw new CodecError("receipt.status must be 0x1 for an included operation");
  }
  const receipt: Mutable<GlauxUserOperationReceipt> = {
    userOpHash: hash,
    sender: data(fields["sender"], "sender", ADDRESS_LENGTH),
    nonce: readQuantity(fields["nonce"], 256, "nonce"),
    actualGasCost: readQuantity(fields["actualGasCost"], 256, "actualGasCost"),
    actualGasUsed: readQuantity(fields["actualGasUsed"], 256, "actualGasUsed"),
    success,
    logs: list(fields["logs"], "logs").map((item, index) => {
      const log = requireRecord(item, `logs[${index}]`);
      if (log["removed"] !== undefined && log["removed"] !== false) {
        throw new CodecError(`logs[${index}].removed must be false for an included operation`);
      }
      const topics = list(log["topics"], `logs[${index}].topics`);
      if (topics.length > 4) {
        throw new CodecError(`logs[${index}] has more than four topics`);
      }
      if (
        (log["transactionHash"] !== undefined && data(log["transactionHash"], "log.transactionHash", WORD_LENGTH) !== transactionHash) ||
        (log["blockHash"] !== undefined && data(log["blockHash"], "log.blockHash", WORD_LENGTH) !== blockHash) ||
        (log["blockNumber"] !== undefined && readQuantity(log["blockNumber"], 256, "log.blockNumber") !== blockNumber)
      ) {
        throw new CodecError(`logs[${index}] belongs to another transaction or block`);
      }
      return {
        address: data(log["address"], `logs[${index}].address`, ADDRESS_LENGTH),
        topics: topics.map((topic, position) =>
          data(topic, `logs[${index}].topics[${position}]`, WORD_LENGTH)),
        data: data(log["data"], `logs[${index}].data`),
      };
    }),
    receipt: { transactionHash, blockHash, blockNumber },
  };
  if (!isAbsent(fields["entryPoint"])) {
    receipt.entryPoint = requirePinnedEntryPoint(fields["entryPoint"]);
  }
  if (!isAbsent(fields["paymaster"])) {
    receipt.paymaster = data(fields["paymaster"], "paymaster", ADDRESS_LENGTH);
  }
  if (!isAbsent(fields["reason"])) {
    if (typeof fields["reason"] !== "string") {
      throw new CodecError("reason must be text");
    }
    receipt.reason = fields["reason"];
  }
  return receipt;
}

interface RpcFailure {
  readonly code: number;
  readonly message: string;
  readonly data: unknown;
}

/** The well-formed JSON-RPC error of an answer, or `undefined` when it has none. */
function readFailure(answer: Fields | undefined): RpcFailure | undefined {
  const error = answer?.["error"];
  if (typeof error !== "object" || error === null || Array.isArray(error)) {
    return undefined;
  }
  const { code, message, data: detail } = error as Fields;
  return Number.isSafeInteger(code) && typeof message === "string"
    ? { code: code as number, message, data: detail }
    : undefined;
}

function parseJsonObject(text: string): Fields | undefined {
  try {
    return requireRecord(JSON.parse(text), "the answer");
  } catch {
    return undefined;
  }
}

// ---------------------------------------------------------------------------------------------------------------
// The client.
// ---------------------------------------------------------------------------------------------------------------

const OPTION_FIELDS = ["url", "chainId", "fetch", "headers", "timeoutMs"] as const;
const WAIT_FIELDS = ["hash", "timeoutMs", "pollingIntervalMs"] as const;
const RECEIPT_METHOD = "eth_getUserOperationReceipt";

function requireFetch(value: unknown): GlauxFetch {
  if (value === undefined) {
    if (typeof runtime.fetch !== "function") {
      throw new CodecError("options.fetch is required: this runtime has no global fetch");
    }
    // Called as a method: a browser refuses a detached `fetch`.
    return (url, init) => (runtime.fetch as GlauxFetch)(url, init);
  }
  if (typeof value !== "function") {
    throw new CodecError("options.fetch must be a function");
  }
  return value as GlauxFetch;
}

function readHeaders(value: unknown): Record<string, string> {
  const headers = Object.create(null) as Record<string, string>;
  const entries = value === undefined ? [] : Object.entries(snapshotRecord(value, "options.headers"));
  for (const [name, text] of entries) {
    if (typeof text !== "string") {
      throw new CodecError(`options.headers.${name} must be a string`);
    }
    headers[name.toLowerCase()] = text;
  }
  headers["content-type"] = "application/json";
  return headers;
}

const NON_SECRET_HEADERS = new Set([
  "accept",
  "accept-encoding",
  "accept-language",
  "cache-control",
  "connection",
  "content-length",
  "content-type",
  "host",
  "origin",
  "pragma",
  "referer",
  "user-agent",
]);
const AUTH_HEADERS = new Set([
  "authorization",
  "proxy-authorization",
  "x-api-key",
  "api-key",
  "apikey",
]);
const SECRET_KEY_PATTERN = /key|token|secret|auth|pass|sig|jwt/i;
const NUMERIC_TOKEN_PATTERN = /^\d+$/;
const GENERIC_TOKENS = new Set([
  "api", "v1", "v2", "v3", "v4", "rpc", "jsonrpc", "json-rpc", "eth", "evm",
  "bundler", "paymaster", "entrypoint", "account-abstraction",
  "mainnet", "testnet", "sepolia", "holesky", "hoodi",
  "ethereum", "ethereum-mainnet", "ethereum-sepolia",
  "base", "base-mainnet", "base-sepolia",
  "arbitrum", "arbitrum-one", "arbitrum-mainnet", "arbitrum-sepolia",
  "optimism", "optimism-mainnet", "optimism-sepolia",
  "polygon", "polygon-mainnet", "polygon-amoy",
  "true", "false", "null",
]);

/** Digits alone may be a chain id, so they are redacted only where the endpoint or a header declares a secret. */
function isRedactableToken(value: string, minLength: number, secret: boolean): boolean {
  return value.length >= minLength && (secret || !NUMERIC_TOKEN_PATTERN.test(value)) &&
    !GENERIC_TOKENS.has(value.toLowerCase());
}

function diagnosticRedactor(url: string, headers: Readonly<Record<string, string>>): (text: string) => string {
  const endpoint = new runtime.URL(url);
  const values = new Set([url, endpoint.href]);
  if (endpoint.origin !== "" && endpoint.origin !== "null") {
    values.add(`${endpoint.origin}${endpoint.pathname}`);
    values.add(endpoint.origin);
  }
  const addToken = (value: string, minLength: number, secret = false): void => {
    if (isRedactableToken(value, minLength, secret)) {
      values.add(value);
    }
    try {
      const decoded = decodeURIComponent(value);
      if (isRedactableToken(decoded, minLength, secret)) {
        values.add(decoded);
      }
    } catch {
      // The literal value still needs redaction when it qualifies.
    }
  };
  addToken(endpoint.username, 6, true);
  addToken(endpoint.password, 6, true);
  addToken(endpoint.hash.slice(1), 8);
  for (const segment of endpoint.pathname.split("/")) {
    addToken(segment, 12);
  }
  endpoint.searchParams.forEach((value, key) => {
    const secret = SECRET_KEY_PATTERN.test(key);
    addToken(value, secret ? 6 : 8, secret);
    addToken(encodeURIComponent(value), secret ? 6 : 8, secret);
  });
  // `searchParams` turns `+` into a space, normalizes escapes and reads a bare `?token` as a name with no value.
  for (const part of endpoint.search.slice(1).split("&")) {
    const separator = part.indexOf("=");
    const secret = separator !== -1 && SECRET_KEY_PATTERN.test(part.slice(0, separator));
    addToken(part.slice(separator + 1), secret ? 6 : 8, secret);
  }
  for (const [name, rawValue] of Object.entries(headers)) {
    if (NON_SECRET_HEADERS.has(name)) {
      continue;
    }
    const value = rawValue.trim();
    const secret = AUTH_HEADERS.has(name) || SECRET_KEY_PATTERN.test(name);
    addToken(value, secret ? 6 : 8, secret);
    if (name === "authorization" || name === "proxy-authorization") {
      addToken(value.replace(/^\S+\s+/, "").trim(), 6, true);
    }
  }
  const alternatives = [...values].sort((a, b) => b.length - a.length)
    .map((value) => value.replace(/[.*+?^${}()|[\]\\]/g, "\\$&"));
  const pattern = new RegExp(alternatives.join("|"), "g");
  return (value) => value.replace(pattern, "****");
}

/** JSON-RPC error details are JSON values. Redact member names and string values while preserving numbers. */
function redactRpcData(value: unknown, redact: (text: string) => string): unknown {
  if (typeof value === "string") return redact(value);
  if (Array.isArray(value)) return value.map((item: unknown) => redactRpcData(item, redact));
  if (value !== null && typeof value === "object") {
    return Object.fromEntries(
      Object.entries(value).map(([name, item]) => [redact(name), redactRpcData(item, redact)]),
    );
  }
  return value;
}

/**
 * A bundler client for the EntryPoint v0.7 that the account pins.
 *
 * A user operation is given in the unpacked form of viem or in the packed form of the SDK. A malformed argument is
 * refused with `CodecError` before any request, and a request that fails throws a `GlauxBundlerError`.
 */
export function createGlauxBundlerClient(options: GlauxBundlerClientOptions): GlauxBundlerClient {
  const fields = readPlainObject(options, OPTION_FIELDS, "options", "the options of the bundler client");
  const url = fields["url"];
  if (typeof url !== "string" || !/^https?:\/\/\S+$/i.test(url)) {
    throw new CodecError("options.url must be an HTTP or HTTPS URL");
  }
  const chainId = fields["chainId"] === undefined ? undefined : requireChainId(fields["chainId"], "options.chainId");
  const send = requireFetch(fields["fetch"]);
  const headers = readHeaders(fields["headers"]);
  let redact: (value: string) => string;
  try {
    redact = diagnosticRedactor(url, headers);
  } catch {
    throw new CodecError("options.url must be an HTTP or HTTPS URL");
  }
  const requestTimeout = requireDelay(fields["timeoutMs"], 10_000, "options.timeoutMs");
  let lastId = 0;

  const call = async (method: string, params: readonly unknown[], timeoutMs = requestTimeout): Promise<unknown> => {
    const id = ++lastId;
    const safeMethod = redact(method);
    let body: string;
    try {
      body = JSON.stringify({ jsonrpc: "2.0", id, method, params }, (_key, value: unknown) => {
        if (typeof value === "number" && !Number.isFinite(value)) {
          throw new CodecError("args.params contains a nonfinite number");
        }
        if (Array.isArray(value)) readPlainArray(value, "args.params array");
        return value;
      });
    } catch {
      throw new CodecError("args.params must be JSON serializable");
    }
    let status: number | undefined;
    let httpFailure: GlauxBundlerError | undefined;
    let responseFailure: GlauxBundlerError | undefined;
    const invalid = (detail: string): GlauxBundlerError => {
      responseFailure = new GlauxBundlerError(
        "response", safeMethod, `${safeMethod} got ${detail}`, status === undefined ? {} : { status },
      );
      return responseFailure;
    };
    const reply = await withTimeout(
      timeoutMs,
      async (signal) => {
        try {
          const response = await send(url, { method: "POST", headers: { ...headers }, body, signal });
          status = response.status;
          if (!Number.isInteger(status) || response.ok !== (status >= 200 && status < 300)) {
            cancelBody(response.body);
            throw invalid("an invalid HTTP response");
          }
          if (!response.ok) {
            httpFailure = new GlauxBundlerError("http", safeMethod, `${safeMethod} got HTTP status ${status}`, { status });
          }
          // A non-transient 4xx can carry a useful JSON-RPC error.
          if (signal.aborted || (httpFailure !== undefined && (status < 400 || status >= 500 || isTransient(httpFailure)))) {
            cancelBody(response.body);
            if (httpFailure !== undefined) throw httpFailure;
            throw invalid("an aborted HTTP response");
          }
          return await readResponseText(response, signal, invalid);
        } catch (error) {
          if (httpFailure !== undefined) throw httpFailure;
          if (responseFailure !== undefined && error === responseFailure) throw responseFailure;
          throw new GlauxBundlerError("network", safeMethod, `${safeMethod} could not read the bundler response`);
        }
      },
      () => httpFailure ?? new GlauxBundlerError("timeout", safeMethod, `${safeMethod} got no answer within ${timeoutMs} ms`),
    );

    const answer = parseJsonObject(reply);
    const failure = readFailure(answer);
    const answersThis = answer?.["id"] === id ||
      (answer?.["id"] === null && (failure?.code === -32700 || failure?.code === -32600));
    if (answer === undefined || answer["jsonrpc"] !== "2.0" || !answersThis) {
      throw httpFailure ?? invalid("no JSON-RPC answer to its request");
    }
    const hasResult = Object.hasOwn(answer, "result");
    if (hasResult === Object.hasOwn(answer, "error") || (!hasResult && failure === undefined)) {
      throw httpFailure ?? invalid("an invalid JSON-RPC result or error");
    }
    if (failure !== undefined) {
      let rpcData: unknown;
      try {
        rpcData = redactRpcData(failure.data, redact);
      } catch {
        // A deeply nested error must not prevent the client from reporting the RPC code.
      }
      throw new GlauxBundlerError("rpc", safeMethod, `${safeMethod} was refused (${failure.code}): ${redact(failure.message)}`, {
        ...(status === undefined ? {} : { status }),
        rpcCode: failure.code,
        rpcData,
      });
    }
    if (httpFailure !== undefined) throw httpFailure;
    return answer["result"];
  };

  const checkChain = async (timeoutMs?: number): Promise<void> => {
    if (chainId === undefined) return;
    const method = "eth_chainId";
    const answer = await call(method, [], timeoutMs);
    parse(method, () => {
      if (requireChainId(readQuantity(answer, 256, method), method) !== chainId) {
        throw new CodecError(`the bundler is not on the configured chain ${chainId}`);
      }
    });
  };

  const supportedEntryPoints = async (): Promise<readonly Address[]> => {
    const method = "eth_supportedEntryPoints";
    const answer = await call(method, []);
    return parse(method, () =>
      list(answer, "the answer").map((item, index) => data(item, `entryPoints[${index}]`, ADDRESS_LENGTH)));
  };

  const checkEntryPoint = async (): Promise<void> => {
    if (!(await supportedEntryPoints()).includes(ENTRYPOINT)) {
      throw new GlauxBundlerError("response", "eth_supportedEntryPoints", `the bundler does not support EntryPoint ${ENTRYPOINT}`);
    }
  };

  const receiptOf = async (hash: Hex32, timeoutMs?: number): Promise<GlauxUserOperationReceipt | undefined> => {
    const answer = await call(RECEIPT_METHOD, [hash], timeoutMs);
    return isAbsent(answer) ? undefined : parse(RECEIPT_METHOD, () => readReceipt(answer, hash));
  };
  const hashOf = (params: unknown): Hex32 =>
    anyCaseHex(snapshotRecord(params, "params")["hash"], "params.hash", WORD_LENGTH);

  const bundler: GlauxBundlerClient = {
    request: async (args) => {
      const request = readPlainObject(args, ["method", "params"], "args", "a JSON-RPC request");
      const method = request["method"];
      if (typeof method !== "string" || method.length === 0) {
        throw new CodecError("args.method must be a non-empty string");
      }
      const params = request["params"];
      return call(method, params === undefined ? [] : readPlainArray(params, "args.params"));
    },

    getSupportedEntryPoints: async () => {
      await checkChain();
      return supportedEntryPoints();
    },

    estimateUserOperationGas: async (userOperation) => {
      const method = "eth_estimateUserOperationGas";
      const packed = packUserOperation(userOperation, "userOperation", "zero");
      const params = [encodeUserOpForBundlerRpc(packed), ENTRYPOINT];
      await checkChain();
      await checkEntryPoint();
      const answer = await call(method, params);
      return parse(method, () => readEstimate(answer, packed.paymasterAndData !== "0x"));
    },

    sendUserOperation: async (userOperation) => {
      const method = "eth_sendUserOperation";
      const packed = packUserOperation(userOperation, "userOperation", "refuse");
      if (packed.signature === "0x") {
        throw new CodecError("userOperation.signature must not be empty");
      }
      const params = [encodeUserOpForBundlerRpc(packed), ENTRYPOINT];
      await checkChain();
      await checkEntryPoint();
      const answer = await call(method, params);
      return parse(method, () => {
        const hash = data(answer, "the hash", WORD_LENGTH);
        if (chainId !== undefined && hash !== computeUserOpHash(packed, chainId)) {
          throw new CodecError("the hash is not that of the submitted operation");
        }
        return hash;
      });
    },

    getUserOperation: async (params) => {
      const method = "eth_getUserOperationByHash";
      const hash = hashOf(params);
      await checkChain();
      const answer = await call(method, [hash]);
      return isAbsent(answer) ? undefined : parse(method, () => readByHash(answer, hash, chainId));
    },

    getUserOperationReceipt: async (params) => {
      const hash = hashOf(params);
      await checkChain();
      return receiptOf(hash);
    },

    waitForUserOperationReceipt: async (params) => {
      const settings = readPlainObject(params, WAIT_FIELDS, "params", "receipt polling parameters");
      const hash = anyCaseHex(settings["hash"], "params.hash", WORD_LENGTH);
      const timeoutMs = requireDelay(settings["timeoutMs"], 120_000, "params.timeoutMs");
      const interval = requireDelay(settings["pollingIntervalMs"], 1_000, "params.pollingIntervalMs");
      const deadline = runtime.performance.now() + timeoutMs;
      const remaining = (): number => deadline - runtime.performance.now();
      let lastFailure: unknown;
      while (remaining() > 0) {
        try {
          await checkChain(Math.min(requestTimeout, remaining()));
          if (remaining() <= 0) break;
          const receipt = await receiptOf(hash, Math.min(requestTimeout, remaining()));
          if (receipt !== undefined && remaining() > 0) {
            return receipt;
          }
          lastFailure = undefined;
        } catch (error) {
          if (!isTransient(error)) {
            if (remaining() <= 0) break;
            throw error;
          }
          lastFailure = error;
        }
        const pause = Math.min(interval, remaining());
        if (pause > 0) {
          await new Promise<void>((resolve) => {
            runtime.setTimeout(resolve, pause);
          });
        }
      }
      throw new GlauxBundlerError("timeout", RECEIPT_METHOD, `no receipt of ${hash} within ${timeoutMs} ms`, {
        cause: lastFailure,
      });
    },
  };
  return Object.freeze(bundler);
}
