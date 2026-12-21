// SPDX-License-Identifier: MIT

/**
 * The unpacked EntryPoint v0.7 user operation that viem builds, and its conversion to the packed form of the SDK.
 *
 * viem writes addresses with an EIP-55 checksum and passes hex text of either case through: both are accepted here
 * and become the canonical lowercase text of the SDK.
 */

import { type Address, type Hex, bytesToHex, concatBytes, hexToBytes, toHex, toUint, uintToBytes } from "../bytes.js";
import type { Encodable } from "../codec/primitives.js";
import { type PackedUserOperation, packAccountGasLimits, packGasFees } from "../erc4337.js";
import { CodecError } from "../errors.js";
import { readUserOperation, requireAddress } from "../strict.js";
import { requireRecord } from "../support.js";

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
  return toHex(typeof value === "string" && value.startsWith("0x") ? value.toLowerCase() : value, name, length);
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
  const fields = requireRecord(op, name);
  if (fields["accountGasLimits"] !== undefined) {
    return readUserOperation(op, name);
  }
  // Ignoring these would drop a factory, a paymaster or gas fees that the caller asked for.
  for (const field of ["initCode", "paymasterAndData", "gasFees"]) {
    if (fields[field] !== undefined && (field === "gasFees" || fields[field] !== "0x")) {
      throw new CodecError(`${name}.${field} belongs to the packed form, which requires ${name}.accountGasLimits`);
    }
  }
  const bytes = (field: string): Hex =>
    fields[field] === undefined ? "0x" : anyCaseHex(fields[field], `${name}.${field}`);
  const gas = (field: string, bits: number): bigint =>
    fields[field] === undefined && missingGas === "zero" ? 0n : toUint(fields[field], bits, `${name}.${field}`);
  const paymasterGas = (field: string): Uint8Array => {
    const limit = fields[field] === undefined ? 0n : toUint(fields[field], 128, `${name}.${field}`);
    if (limit !== 0n && fields["paymaster"] === undefined) {
      throw new CodecError(`${name}.${field} requires ${name}.paymaster`);
    }
    return uintToBytes(limit, 16);
  };
  const paymasterLimits = concatBytes(
    paymasterGas("paymasterVerificationGasLimit"), paymasterGas("paymasterPostOpGasLimit"),
  );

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
    return bytesToHex(concatBytes(hexToBytes(head), middle(), hexToBytes(data)));
  };

  return {
    sender:
      fields["sender"] === undefined && sender !== undefined
        ? sender
        : requireAddress(fields["sender"], `${name}.sender`),
    nonce: toUint(fields["nonce"], 256, `${name}.nonce`),
    initCode: prefixed("factory", "factoryData", () => new Uint8Array(0)),
    callData: anyCaseHex(fields["callData"], `${name}.callData`),
    accountGasLimits: packAccountGasLimits(gas("verificationGasLimit", 128), gas("callGasLimit", 128)),
    preVerificationGas: gas("preVerificationGas", 256),
    gasFees: packGasFees(gas("maxPriorityFeePerGas", 128), gas("maxFeePerGas", 128)),
    paymasterAndData: prefixed("paymaster", "paymasterData", () => paymasterLimits),
    signature: bytes("signature"),
  };
}
