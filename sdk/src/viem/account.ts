// SPDX-License-Identifier: MIT

/**
 * The account as a viem `SmartAccount`, for the built-in ERC-4337 port with two current curve keys.
 *
 * The types are structural: this module imports nothing from viem. The object is complete, so give it to a viem
 * bundler client as `account`. Do not pass it through `toSmartAccount` of viem, which would wrap the ERC-6492
 * signature of an account that is not deployed a second time.
 *
 * The state of the account is read from the chain for every answer that depends on it:
 *
 *     no code            the operation carries `factory` and `factoryData`, message signatures are ERC-6492
 *     clone, not used    no factory, the signature ends with the birth segment, message signatures are ERC-6492
 *     initialized        no factory, plain signatures, and the opening must be that of the current configuration
 *
 * An account that is migrated, upgraded or locked is refused: its curve keys do not serve ERC-4337.
 */

import {
  type Address,
  type BytesLike,
  type Hex,
  type Hex32,
  type UintLike,
  ADDRESS_LENGTH,
  WORD_LENGTH,
  bytesToHex,
  concatBytes,
  hexToBytes,
  toUint,
} from "../bytes.js";
import {
  type BirthSegment,
  birthCommitment,
  decodeExecute4337Calldata,
  encodeExecute4337Calldata,
  encodeUserOpSignature,
} from "../codec/operations.js";
import {
  type CurveOpening,
  type CurveSig,
  type DecodedCall,
  type Encodable,
  AD_LEN_MAX,
  CALLS_MAX,
  curveOpeningCommitment,
} from "../codec/primitives.js";
import { create2Address, decodeStateWord } from "../commitment.js";
import { ABI_STATE, CF_LEN_MAX, ENTRYPOINT, KIND_P256_WEBAUTHN, ZERO_ADDRESS, ZERO_WORD } from "../constants.js";
import { deploymentInitHash, TESTNET_CANDIDATE_MANIFESTS } from "../deployments.js";
import type { Call } from "../digests.js";
import { signErc1271Message } from "../erc1271.js";
import { buildGlauxInitCode, signUserOperation, unpackAccountGasLimits } from "../erc4337.js";
import { buildGlauxErc6492Signature } from "../erc6492.js";
import { CodecError, CommitmentError } from "../errors.js";
import { type EstimateSignedCallGasOptions, batchCallGasFloor, estimateSignedCallGas } from "../gas.js";
import type { CurveSigner, Eip1193Provider } from "../signers/types.js";
import { addressWord, maxOperationFeeOf, readPlainArray, readPlainObject, requireAddress, selectorOf, uintWord } from "../strict.js";
import {
  matchesClone,
  readCode,
  requireChainId,
  requireProvider,
  requireQuorum,
  resolveInitHash,
  rpcData,
  rpcRead,
  toQuantity,
  zeroFingerprintBirth,
} from "../support.js";
import { type GlauxSignableMessage, type GlauxTypedData, hashPersonalMessage, hashTypedData } from "./messages.js";
import { type GlauxUserOperationInput, anyCaseHex, packUserOperation, readQuantity, snapshotRecord } from "./userOperation.js";

// ---------------------------------------------------------------------------------------------------------------
// Types.
// ---------------------------------------------------------------------------------------------------------------

/**
 * The part of a viem client that the account uses. A `PublicClient`, a `WalletClient` with a node transport and an
 * EIP-1193 provider all have it. The arguments are untyped because viem types `request` per method.
 */
export interface GlauxViemClient {
  request(args: { readonly method: any; readonly params?: any }): Promise<any>;
}

/** A call as viem gives it to `encodeCalls`. */
export interface GlauxViemCall {
  readonly to: Hex;
  readonly value?: bigint | undefined;
  readonly data?: Hex | undefined;
  /**
   * The gas the call must receive: the budget the keys sign. Without it the call is simulated alone with
   * `estimateSignedCallGas`, so a call that depends on an earlier call of its batch needs it.
   */
  readonly minCallGas?: UintLike | undefined;
}

/** What a signature authorizes, for the choice of its expiry. */
export type GlauxSignaturePurpose = "userOperation" | "message";

/** Options of `toGlauxViemSmartAccount`. */
export interface ToGlauxViemSmartAccountOptions<TClient extends GlauxViemClient = GlauxViemClient> {
  /** A client of the network of the account. */
  readonly client: TClient;
  readonly address: Hex;
  /** The expected network. The account is refused when the client answers another chain id. */
  readonly chainId?: UintLike;
  /** The opening of the current configuration on the two voting seats. */
  readonly opening: Encodable<CurveOpening>;
  /** The signer of the key revealed at `opening.i0`. */
  readonly signer0: CurveSigner;
  /** The signer of the key revealed at `opening.i1`. */
  readonly signer1: CurveSigner;
  /** The birth of the account, needed until it is initialized. It must have no post-quantum fingerprint. */
  readonly birth?: Encodable<BirthSegment>;
  /** The entry contract. Required with `birth`. */
  readonly entry?: Hex;
  /** The creation hash of the clones of the account implementation. */
  readonly initHash?: BytesLike;
  /** The account implementation, from which the creation hash is computed. */
  readonly impl?: BytesLike;
  /** The key of the EntryPoint nonce when `getNonce` is given none. It defaults to 0. */
  readonly nonceKey?: UintLike;
  /** The expiry to sign, in seconds since the epoch. It defaults to one hour from the clock of this machine. */
  readonly validUntil?: (purpose: GlauxSignaturePurpose) => UintLike | Promise<UintLike>;
  /** The bounds of the gas estimate of a call with no `minCallGas`. */
  readonly estimateGasOptions?: EstimateSignedCallGasOptions;
  /** Optional maximum fee in wei for an operation without a paymaster. */
  readonly maxOperationFeeWei?: UintLike;
}

const ENTRYPOINT_ABI = Object.freeze([
  Object.freeze({
    type: "function",
    name: "getNonce",
    stateMutability: "view",
    inputs: Object.freeze([
      Object.freeze({ name: "sender", type: "address" }),
      Object.freeze({ name: "key", type: "uint192" }),
    ] as const),
    outputs: Object.freeze([Object.freeze({ name: "nonce", type: "uint256" })] as const),
  }),
] as const);

/** The account, with the members of a viem `SmartAccount` for EntryPoint v0.7. */
export interface GlauxViemSmartAccount<TClient extends GlauxViemClient = GlauxViemClient> {
  readonly type: "smart";
  readonly client: TClient;
  /** The address in lowercase. */
  readonly address: Address;
  readonly entryPoint: {
    readonly abi: typeof ENTRYPOINT_ABI;
    readonly address: Address;
    readonly version: "0.7";
  };
  getAddress(): Promise<Address>;
  /** True when the account has code, initialized or not. */
  isDeployed(): Promise<boolean>;
  /** The factory of an account with no code, and no field for one that has code. */
  getFactoryArgs(): Promise<{ readonly factory?: Address | undefined; readonly factoryData?: Hex | undefined }>;
  /** The next nonce of the EntryPoint for a key. */
  getNonce(parameters?: { readonly key?: bigint | undefined }): Promise<bigint>;
  /** The `callData` of a batch, bound to the current configuration. */
  encodeCalls(calls: readonly GlauxViemCall[]): Promise<Hex>;
  decodeCalls(data: Hex): Promise<readonly DecodedCall[]>;
  /** A signature of the right form and size that authorizes nothing, for gas estimation. */
  getStubSignature(): Promise<Hex>;
  /** Sign a 32-byte hash as a message of the account. */
  sign(parameters: { readonly hash: Hex }): Promise<Hex>;
  /** Sign an EIP-191 personal message. */
  signMessage(parameters: { readonly message: GlauxSignableMessage }): Promise<Hex>;
  /** Sign EIP-712 typed data. */
  signTypedData(parameters: GlauxTypedData): Promise<Hex>;
  /**
   * Sign a user operation and return its signature.
   *
   * Refused with `CommitmentError` before any key is used: another sender or network, a `callData` made for another
   * configuration, a factory that does not match the state of the account, a `callGasLimit` below
   * `batchCallGasFloor` of the calls, or an unsponsored operation whose maximum fee exceeds `maxOperationFeeWei`.
   */
  signUserOperation(
    parameters: GlauxUserOperationInput & { readonly chainId?: number | undefined },
  ): Promise<Hex>;
}

// ---------------------------------------------------------------------------------------------------------------
// The account.
// ---------------------------------------------------------------------------------------------------------------

const OPTION_FIELDS = [
  "client", "address", "chainId", "opening", "signer0", "signer1", "birth", "entry", "initHash", "impl", "nonceKey",
  "validUntil", "estimateGasOptions", "maxOperationFeeWei",
] as const;
const CALL_FIELDS = ["to", "value", "data", "minCallGas"] as const;
const ESTIMATE_FIELDS = ["minGas", "maxGas", "safetyMarginGas", "blockTag"] as const;
const GET_NONCE = hexToBytes(selectorOf("getNonce(address,uint192)"));
const DEFAULT_VALIDITY_SECONDS = 3_600;

/** The largest expiry: it is as long as any other one. */
const STUB_VALID_UNTIL = 0xff_ffff_ffffn;
/** Words below half the order of both curves, so that a verifier does its whole work before it refuses them. */
const STUB_SCALAR: Hex32 = `0x${"11".repeat(WORD_LENGTH)}`;
/** The maximum encoded WebAuthn lengths, with nonzero bytes for the calldata gas estimate. */
const STUB_AUTHENTICATOR_DATA: Hex = `0x${"ff".repeat(AD_LEN_MAX)}`;
const STUB_CLIENT_DATA_FIELDS: Hex = `0x${"ff".repeat(CF_LEN_MAX)}`;

function stubCurveSig(kind: CurveSigner["kind"]): CurveSig {
  return kind === KIND_P256_WEBAUTHN
    ? {
        kind,
        authenticatorData: STUB_AUTHENTICATOR_DATA,
        clientDataFields: STUB_CLIENT_DATA_FIELDS,
        r: STUB_SCALAR,
        s: STUB_SCALAR,
      }
    : { kind, r: STUB_SCALAR, s: STUB_SCALAR };
}

function snapshotSigner(signer: CurveSigner): CurveSigner {
  return {
    kind: signer.kind,
    key: signer.key,
    slotHash: signer.slotHash,
    signVote: signer.signVote.bind(signer),
    signDigest: (...args) => signer.signDigest(...args),
    signProof: (...args) => signer.signProof(...args),
  };
}

/** The state of the account that its operations and signatures depend on. */
type AccountView =
  | { readonly status: "undeployed" | "uninitialized"; readonly updateNonce: 0 }
  | { readonly status: "initialized"; readonly updateNonce: number };

/** How an account that is not initialized yet comes to be. */
interface Creation {
  readonly birth: BirthSegment;
  readonly entry: Address;
  /** `entry(20) || c(32) || birthLen(2) || BirthSegment`. */
  readonly initCode: Hex;
}

/**
 * Make a viem `SmartAccount` of an account and two of its curve signers.
 *
 * It checks the client's chain id before reading account state. Refused before any key is used: signers that do not hold the keys of
 * `opening` (`SignerError`), a client of another network than `chainId`, a birth with a post-quantum fingerprint and
 * a birth that the account would not accept (`CommitmentError`).
 */
export async function toGlauxViemSmartAccount<TClient extends GlauxViemClient>(
  input: ToGlauxViemSmartAccountOptions<TClient>,
): Promise<GlauxViemSmartAccount<TClient>> {
  const options = readPlainObject(input, OPTION_FIELDS, "options", "the options of the viem account") as unknown as
    ToGlauxViemSmartAccountOptions<TClient>;
  const { client } = options;
  requireProvider(client);
  const provider: Eip1193Provider = { request: client.request.bind(client) };
  const estimateGasOptions = options.estimateGasOptions === undefined ? undefined
    : readPlainObject(options.estimateGasOptions, ESTIMATE_FIELDS, "options.estimateGasOptions", "gas estimate options");
  const address = requireAddress(options.address, "options.address");
  const quorum = requireQuorum(options.opening, options.signer0, options.signer1, "options");
  const { opening } = quorum;
  const signer0 = snapshotSigner(quorum.signer0);
  const signer1 = snapshotSigner(quorum.signer1);
  const commitment = curveOpeningCommitment(opening);
  const impl = typeof options.impl === "string" ? requireAddress(options.impl, "options.impl")
    : options.impl === undefined ? undefined : anyCaseHex(options.impl, "options.impl", ADDRESS_LENGTH);
  const entry = options.entry === undefined ? undefined : requireAddress(options.entry, "options.entry");
  const expectedChainId = options.chainId === undefined ? undefined : requireChainId(options.chainId, "options.chainId");
  const entryManifest = Object.values(TESTNET_CANDIDATE_MANIFESTS).find((manifest) => manifest.addresses.Entry === entry);
  const entryInitHash = entryManifest === undefined ? undefined : deploymentInitHash(entryManifest);
  const configuredInitHash = resolveInitHash(
    options.initHash === undefined ? undefined : anyCaseHex(options.initHash, "options.initHash", WORD_LENGTH),
    impl, "options",
  );
  if (entryInitHash !== undefined && configuredInitHash !== undefined && entryInitHash !== configuredInitHash) {
    throw new CommitmentError("options.entry belongs to another clone implementation");
  }
  const initHash = configuredInitHash ?? entryInitHash;
  const nonceKey = options.nonceKey === undefined ? 0n : toUint(options.nonceKey, 192, "options.nonceKey");
  const feeCeiling = options.maxOperationFeeWei;
  const maxOperationFeeWei = feeCeiling === undefined ? undefined : toUint(feeCeiling, 256, "options.maxOperationFeeWei");
  const expiry = options.validUntil;
  if (expiry !== undefined && typeof expiry !== "function") {
    throw new CodecError("options.validUntil must be a function");
  }

  let creation: Creation | undefined;
  if (options.birth !== undefined) {
    if (entry === undefined) {
      throw new CodecError("options.entry is required with options.birth");
    }
    if (entry === ZERO_ADDRESS) {
      throw new CodecError("options.entry must be nonzero");
    }
    if (initHash === undefined) {
      throw new CodecError("options.initHash or options.impl is required with an unknown options.entry");
    }
    const birth = zeroFingerprintBirth(options.birth, "options.birth");
    if (create2Address(birthCommitment(birth), initHash) !== address) {
      throw new CommitmentError("options.birth does not give options.address");
    }
    creation = { birth, entry, initCode: buildGlauxInitCode(entry, birth, address) };
  }

  const readChainId = async (): Promise<bigint> =>
    requireChainId(readQuantity(await rpcRead(provider, "eth_chainId", []), 256, "eth_chainId"), "eth_chainId");
  const chainId = await readChainId();
  if (expectedChainId !== undefined && expectedChainId !== chainId) {
    throw new CommitmentError(`options.client is on the network ${chainId}, not on options.chainId`);
  }
  const checkChain = async (): Promise<void> => {
    if (await readChainId() !== chainId) {
      throw new CommitmentError("options.client has switched networks");
    }
  };

  const requireCreation = (): Creation => {
    if (creation === undefined) {
      throw new CommitmentError("the account is not initialized: options.birth and options.entry are required");
    }
    if (birthCommitment(creation.birth) !== commitment) {
      throw new CommitmentError("the account is not initialized: options.opening must open the commitment of its birth");
    }
    return creation;
  };

  const readView = async (): Promise<AccountView> => {
    await checkChain();
    const header = snapshotRecord(await rpcRead(provider, "eth_getBlockByNumber", ["latest", false]), "block");
    const block = toQuantity(readQuantity(header["number"], 256, "block.number"));
    const code = await readCode(provider, address, block);
    if (code === "0x") {
      return { status: "undeployed", updateNonce: 0 };
    }
    if (!matchesClone(code, initHash)) {
      throw new CommitmentError(`${address} is not a clone of the expected implementation`);
    }
    const answer = await rpcRead(provider, "eth_call", [{ to: address, data: ABI_STATE }, block]);
    const word = anyCaseHex(rpcData(answer, "state()"), "state()", WORD_LENGTH);
    if (word === ZERO_WORD) {
      return { status: "uninitialized", updateNonce: 0 };
    }
    const state = decodeStateWord(word);
    if (!state.anchored || !state.rotated || state.modePq || state.lock || state.upgraded || state.reserved !== 0) {
      throw new CommitmentError(`the state of ${address} does not serve ERC-4337 with its curve keys`);
    }
    if (state.commitmentHigh !== decodeStateWord(commitment).commitmentHigh) {
      throw new CommitmentError("options.opening does not open the current configuration of the account");
    }
    return { status: "initialized", updateNonce: state.updateNonce };
  };

  const validUntil = async (purpose: GlauxSignaturePurpose): Promise<UintLike> =>
    expiry === undefined ? Math.floor(Date.now() / 1_000) + DEFAULT_VALIDITY_SECONDS : await expiry(purpose);

  const signHash = async (hash: Hex32): Promise<Hex> => {
    const { status } = await readView();
    const origin = status === "initialized" ? undefined : requireCreation();
    const { signature } = await signErc1271Message({
      account: address,
      chainId,
      hash,
      validUntil: await validUntil("message"),
      opening,
      signer0,
      signer1,
    });
    return origin === undefined ? signature : buildGlauxErc6492Signature(origin.entry, origin.birth, signature);
  };

  const readCall = (value: unknown, name: string) => {
    // A call given as `abi` and `functionName` would otherwise lose its calldata.
    const fields = readPlainObject(value, CALL_FIELDS, name, "an encoded call");
    const to = requireAddress(fields["to"], `${name}.to`);
    const amount = fields["value"] === undefined ? 0n : toUint(fields["value"], 256, `${name}.value`);
    const data = fields["data"] === undefined ? "0x" : anyCaseHex(fields["data"], `${name}.data`);
    const minCallGas =
      fields["minCallGas"] === undefined
        ? undefined
        : toUint(fields["minCallGas"], 32, `${name}.minCallGas`);
    if (minCallGas === 0n) {
      throw new CodecError(`${name}.minCallGas must not be zero`);
    }
    return { to, value: amount, minCallGas, data };
  };

  const account: GlauxViemSmartAccount<TClient> = {
    type: "smart",
    client,
    address,
    entryPoint: Object.freeze({ abi: ENTRYPOINT_ABI, address: ENTRYPOINT, version: "0.7" }),

    getAddress: async () => address,

    isDeployed: async () => {
      await checkChain();
      return (await readCode(provider, address, "latest")) !== "0x";
    },

    getFactoryArgs: async () => {
      const { status } = await readView();
      if (status !== "undeployed") {
        return {};
      }
      const initCode = hexToBytes(requireCreation().initCode);
      return {
        factory: bytesToHex(initCode.subarray(0, ADDRESS_LENGTH)),
        factoryData: bytesToHex(initCode.subarray(ADDRESS_LENGTH)),
      };
    },

    getNonce: async (parameters) => {
      const fields = parameters === undefined ? {} : readPlainObject(parameters, ["key"], "parameters", "nonce parameters");
      const key = fields["key"] === undefined ? nonceKey : toUint(fields["key"], 192, "key");
      await checkChain();
      const data = bytesToHex(concatBytes(GET_NONCE, addressWord(address), uintWord(key)));
      const answer = await rpcRead(provider, "eth_call", [{ to: ENTRYPOINT, data }, "latest"]);
      const nonce = BigInt(anyCaseHex(rpcData(answer, "getNonce()"), "getNonce()", WORD_LENGTH));
      if (nonce >> 64n !== key) {
        throw new CodecError("getNonce() answered the nonce of another key");
      }
      return nonce;
    },

    encodeCalls: async (calls) => {
      const batch = readPlainArray(calls, "calls", CALLS_MAX).map((call, index) => readCall(call, `calls[${index}]`));
      const { updateNonce } = await readView();
      const encoded: Call[] = [];
      for (const { to, value, data, minCallGas } of batch) {
        const gas = minCallGas ?? await estimateSignedCallGas(provider, { from: address, to, value, data }, estimateGasOptions);
        encoded.push({ to, value, data, minCallGas: gas });
      }
      return bytesToHex(
        encodeExecute4337Calldata({ expectedConfig: commitment, expectedUpdateNonce: updateNonce, calls: encoded }),
      );
    },

    decodeCalls: async (data) => decodeExecute4337Calldata(anyCaseHex(data, "data")).calls,

    getStubSignature: async () => {
      const { status } = await readView();
      const origin = status === "initialized" ? undefined : requireCreation();
      const authorization = {
        validUntil: STUB_VALID_UNTIL,
        opening,
        sig0: stubCurveSig(signer0.kind),
        sig1: stubCurveSig(signer1.kind),
      };
      return bytesToHex(
        encodeUserOpSignature(
          status === "uninitialized" && origin !== undefined ? { ...authorization, birth: origin.birth } : authorization,
        ),
      );
    },

    sign: async (parameters) => signHash(anyCaseHex(snapshotRecord(parameters, "parameters")["hash"], "hash", WORD_LENGTH)),

    signMessage: async (parameters) => signHash(hashPersonalMessage(snapshotRecord(parameters, "parameters")["message"])),

    signTypedData: async (typedData) => signHash(hashTypedData(typedData)),

    signUserOperation: async (parameters) => {
      const { chainId: requested, ...operation } = snapshotRecord(parameters, "userOperation");
      if (requested !== undefined && requireChainId(requested, "userOperation.chainId") !== chainId) {
        throw new CommitmentError(`userOperation.chainId is not the network of the account, ${chainId}`);
      }
      const userOp = packUserOperation(operation, "userOperation", "refuse", address);
      if (userOp.sender !== address) {
        throw new CommitmentError(`userOperation.sender must be ${address}`);
      }
      if (maxOperationFeeWei !== undefined && userOp.paymasterAndData === "0x") {
        const fee = maxOperationFeeOf(userOp.accountGasLimits, userOp.preVerificationGas, userOp.gasFees);
        if (fee > maxOperationFeeWei) {
          throw new CommitmentError(`userOperation maximum fee of ${fee} wei exceeds maxOperationFeeWei (${maxOperationFeeWei} wei)`);
        }
      }
      const execution = decodeExecute4337Calldata(userOp.callData);
      const floor = batchCallGasFloor(execution.calls);
      const { callGasLimit } = unpackAccountGasLimits(userOp.accountGasLimits);
      if (callGasLimit === 0n || callGasLimit < floor) {
        throw new CommitmentError(
          callGasLimit === 0n
            ? "userOperation.callGasLimit must be positive"
            : `userOperation.callGasLimit is below the gas floor of the calls (${floor})`,
        );
      }

      const view = await readView();
      if (execution.expectedUpdateNonce !== view.updateNonce) {
        throw new CommitmentError("userOperation.callData was made for another configuration nonce: encode it again");
      }
      const expectedInitCode = view.status === "undeployed" ? requireCreation().initCode : "0x";
      if (userOp.initCode !== expectedInitCode) {
        throw new CommitmentError("the factory of userOperation does not match the state of the account: call getFactoryArgs");
      }
      const signed = await signUserOperation({
        userOp,
        chainId,
        validUntil: await validUntil("userOperation"),
        opening,
        signer0,
        signer1,
        // The entry contract initializes the account it creates. A clone deployed by someone else needs its birth.
        ...(view.status === "uninitialized" ? { birth: requireCreation().birth } : {}),
      });
      return signed.signature;
    },
  };
  return Object.freeze(account);
}
