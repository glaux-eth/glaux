// SPDX-License-Identifier: MIT

/**
 * The unpacked EntryPoint v0.7 user operation that viem builds, and its conversion to the packed form of the SDK.
 *
 * viem writes addresses with an EIP-55 checksum and passes hex text of either case through: both are accepted here
 * and become the canonical lowercase text of the SDK.
 */

import {
  type Address, type Hex, ADDRESS_LENGTH, bytesToHex, bytesToUint, concatBytes, hexToBytes, toUint, uintToBytes,
} from "../bytes.js";
import type { Encodable } from "../codec/primitives.js";
import { ZERO_ADDRESS } from "../constants.js";
import {
  type PackedUserOperation, packAccountGasLimits, packGasFees, unpackAccountGasLimits, unpackGasFees,
} from "../erc4337.js";
import { CodecError } from "../errors.js";
import { readPaymasterAndData, readPlainObject, readUserOperation, requireAddress, requireBytes } from "../strict.js";
import { type Fields, requireRecord, rpcQuantity } from "../support.js";

/** The gas and fee fields of an unpacked user operation. */
export interface GlauxViemUserOperationGas {
  readonly callGasLimit: bigint;
  readonly verificationGasLimit: bigint;
  readonly preVerificationGas: bigint;
  readonly maxFeePerGas: bigint;
  readonly maxPriorityFeePerGas: bigint;
}

/** The fields of an unpacked user operation other than its gas and fees. */
export interface GlauxViemUserOperationBody {
  readonly sender?: Hex | undefined;
  readonly nonce: bigint;
  readonly factory?: Hex | undefined;
  readonly factoryData?: Hex | undefined;
  readonly callData: Hex;
  readonly paymaster?: Hex | undefined;
  readonly paymasterData?: Hex | undefined;
  readonly paymasterVerificationGasLimit?: bigint | undefined;
  readonly paymasterPostOpGasLimit?: bigint | undefined;
  readonly signature?: Hex | undefined;
}

/** A user operation in the unpacked EntryPoint v0.7 form of viem. Other fields of a viem request are ignored. */
export type GlauxViemUserOperation = GlauxViemUserOperationBody & GlauxViemUserOperationGas;

/** A user operation whose gas is still to be estimated: a missing gas or fee field counts as zero. */
export type GlauxViemUserOperationDraft = GlauxViemUserOperationBody & {
  readonly [Field in keyof GlauxViemUserOperationGas]?: bigint | undefined;
};

/** A user operation in the unpacked form of viem or in the packed form of the SDK. */
export type GlauxUserOperationInput<Unpacked = GlauxViemUserOperation> = Unpacked | Encodable<PackedUserOperation>;

/** Bytes given as a `Uint8Array` or as hex text of either case, as canonical hex text. */
export function anyCaseHex(value: unknown, name: string, length?: number): Hex {
  return bytesToHex(requireBytes(
    typeof value === "string" && value.startsWith("0x") ? value.toLowerCase() : value, name, length,
  ));
}

/** Read own data fields from a record whose keys depend on the input. */
export function snapshotRecord(value: unknown, name: string): Fields {
  return readPlainObject(value, Object.keys(requireRecord(value, name)), name, name);
}

/** JSON-RPC quantities use the shortest hexadecimal representation. */
export function readQuantity(value: unknown, bits: number, name: string): bigint {
  if (typeof value === "string" && value.length > 3 && value.startsWith("0x0")) {
    throw new CodecError(`${name} must be a hex quantity without leading zeros`);
  }
  return toUint(rpcQuantity(value, name), bits, name);
}

/** EntryPoint v0.7 rejects larger gas or fee values with AA94. */
const GAS_BITS = 120;
const PACKED_ONLY_FIELDS = ["initCode", "paymasterAndData", "gasFees"] as const;

function validatePacked(op: PackedUserOperation, name: string): PackedUserOperation {
  const { initCode } = op;
  if (initCode !== "0x" && (initCode.length < 2 + 2 * ADDRESS_LENGTH || initCode.startsWith(ZERO_ADDRESS))) {
    throw new CodecError(`${name}.initCode must be empty or include a nonzero factory address`);
  }
  const paymaster = readPaymasterAndData(op.paymasterAndData, `${name}.paymasterAndData`);
  const gas = {
    ...unpackAccountGasLimits(op.accountGasLimits),
    ...unpackGasFees(op.gasFees),
    preVerificationGas: op.preVerificationGas,
    paymasterVerificationGasLimit: bytesToUint(paymaster.subarray(ADDRESS_LENGTH, ADDRESS_LENGTH + 16)),
    paymasterPostOpGasLimit: bytesToUint(paymaster.subarray(ADDRESS_LENGTH + 16, ADDRESS_LENGTH + 32)),
  };
  for (const [field, value] of Object.entries(gas)) {
    toUint(value, GAS_BITS, `${name}.${field}`);
  }
  return op;
}

/**
 * The packed form of a user operation.
 *
 * `missingGas` says what an absent gas or fee field is: an error for an operation to sign or to send, zero for one
 * to estimate. An absent paymaster gas limit is zero, as viem packs it.
 */
export function packUserOperation(
  op: unknown,
  name: string,
  missingGas: "refuse" | "zero",
  sender?: Address,
): PackedUserOperation {
  const fields = snapshotRecord(op, name);
  if (fields["authorization"] != null || fields["eip7702Auth"] != null) {
    throw new CodecError(`${name} cannot carry an EIP-7702 authorization with EntryPoint v0.7`);
  }
  if (fields["accountGasLimits"] !== undefined) {
    return validatePacked(readUserOperation(fields, name), name);
  }
  // Ignoring these would drop a factory, a paymaster or gas fees that the caller asked for.
  for (const field of PACKED_ONLY_FIELDS) {
    if (fields[field] !== undefined && (field === "gasFees" || fields[field] !== "0x")) {
      throw new CodecError(`${name}.${field} belongs to the packed form, which requires ${name}.accountGasLimits`);
    }
  }
  const bytes = (field: string): Hex =>
    fields[field] === undefined ? "0x" : anyCaseHex(fields[field], `${name}.${field}`);
  const gas = (field: string): bigint =>
    fields[field] === undefined && missingGas === "zero" ? 0n : toUint(fields[field], GAS_BITS, `${name}.${field}`);
  const paymasterGas = (field: string): Uint8Array => {
    const limit = fields[field] === undefined ? 0n : toUint(fields[field], GAS_BITS, `${name}.${field}`);
    if (limit !== 0n && fields["paymaster"] === undefined) {
      throw new CodecError(`${name}.${field} requires ${name}.paymaster`);
    }
    return uintToBytes(limit, 16);
  };
  const paymasterLimits = concatBytes(
    paymasterGas("paymasterVerificationGasLimit"), paymasterGas("paymasterPostOpGasLimit"),
  );
  if (fields["factory"] !== undefined && fields["factoryData"] === undefined) {
    throw new CodecError(`${name}.factory requires ${name}.factoryData`);
  }

  /** `head(20) || middle || data`, or nothing when the address field is absent. */
  const prefixed = (field: string, dataField: string, middle: () => Uint8Array): Hex => {
    const data = bytes(dataField);
    if (fields[field] === undefined) {
      if (data !== "0x") {
        throw new CodecError(`${name}.${dataField} requires ${name}.${field}`);
      }
      return "0x";
    }
    const head = requireAddress(fields[field], `${name}.${field}`);
    if (field === "factory" && head === ZERO_ADDRESS) {
      throw new CodecError(`${name}.${field} must be nonzero`);
    }
    return bytesToHex(concatBytes(hexToBytes(head), middle(), hexToBytes(data)));
  };

  const paymasterAndData = prefixed("paymaster", "paymasterData", () => paymasterLimits);
  readPaymasterAndData(paymasterAndData, `${name}.paymasterAndData`);
  return {
    sender:
      fields["sender"] === undefined && sender !== undefined
        ? sender
        : requireAddress(fields["sender"], `${name}.sender`),
    nonce: toUint(fields["nonce"], 256, `${name}.nonce`),
    initCode: prefixed("factory", "factoryData", () => new Uint8Array(0)),
    callData: anyCaseHex(fields["callData"], `${name}.callData`),
    accountGasLimits: packAccountGasLimits(gas("verificationGasLimit"), gas("callGasLimit")),
    preVerificationGas: gas("preVerificationGas"),
    gasFees: packGasFees(gas("maxPriorityFeePerGas"), gas("maxFeePerGas")),
    paymasterAndData,
    signature: bytes("signature"),
  };
}
