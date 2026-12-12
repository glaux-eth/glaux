// SPDX-License-Identifier: MIT

import { hexToBytes, toUint, type Hex } from "../src/bytes.js";
import { packAccountGasLimits, packGasFees, type PackedUserOperation } from "../src/erc4337.js";

export type FeeProfile = "local-zero-fee" | "bundler-realistic";
export type PackedGasFields = Pick<PackedUserOperation, "accountGasLimits" | "preVerificationGas" | "gasFees">;

const CALL_GAS_LIMIT = 500_000n;
const DEFAULT_PRIORITY_FEE = 1_000_000_000n;
const MAX_VERIFICATION_GAS = 500_000n; // ERC-7562 LIM-060 is exclusive.
const VALIDATION_GAS_SLACK = 4_000n; // ERC-7562 LIM-030.
const BASE_TRANSACTION_GAS = 21_000n;
const PRE_VERIFICATION_MARGIN = 29_000n; // Base gas plus margin covers the LIM-070 overhead.
const ENTRYPOINT_GAS_BITS = 120; // EntryPoint v0.7 rejects larger gas or fee fields (AA94).

type RealisticOptions = {
  profile: "bundler-realistic";
  baseFeePerGas: bigint | number;
  maxPriorityFeePerGas?: bigint | number;
  estimatedValidationGas: bigint | number;
  validationGasMargin?: bigint | number;
  callGasLimit?: bigint | number;
  /** Serialize the single-op handleOps call with the final signature length and worst-case unknown bytes. */
  serializeHandleOps: (gas: PackedGasFields) => Hex;
};

export function parseFeeProfile(value = "local-zero-fee"): FeeProfile {
  if (value === "local-zero-fee" || value === "bundler-realistic") return value;
  throw new RangeError("fee profile must be local-zero-fee or bundler-realistic");
}

function gasValue(value: unknown, name: string, minimum = 0n): bigint {
  const parsed = toUint(value, ENTRYPOINT_GAS_BITS, name);
  if (parsed < minimum) throw new RangeError(`${name} must be at least ${minimum}`);
  return parsed;
}

function realisticGas({
  baseFeePerGas, maxPriorityFeePerGas = DEFAULT_PRIORITY_FEE, estimatedValidationGas,
  validationGasMargin = VALIDATION_GAS_SLACK, callGasLimit = CALL_GAS_LIMIT,
}: RealisticOptions) {
  const baseFee = gasValue(baseFeePerGas, "baseFeePerGas");
  const priorityFee = gasValue(maxPriorityFeePerGas, "maxPriorityFeePerGas", 1n);
  const estimate = gasValue(estimatedValidationGas, "estimatedValidationGas", 1n);
  const margin = gasValue(validationGasMargin, "validationGasMargin");
  return {
    verificationGasLimit: gasValue(estimate + (margin < VALIDATION_GAS_SLACK ? VALIDATION_GAS_SLACK : margin), "verificationGasLimit"),
    callGasLimit: gasValue(callGasLimit, "callGasLimit", 1n),
    maxPriorityFeePerGas: priorityFee,
    maxFeePerGas: gasValue(2n * baseFee + priorityFee, "maxFeePerGas"),
  };
}

function estimatePreVerificationGas(calldata: Hex): bigint {
  const bytes = hexToBytes(calldata, "serialized handleOps calldata");
  if (bytes.length === 0) throw new RangeError("serialized handleOps calldata must be nonempty");
  let gas = BASE_TRANSACTION_GAS + PRE_VERIFICATION_MARGIN;
  for (const byte of bytes) gas += byte === 0 ? 4n : 16n;
  return gas;
}

/** Fee fields and maximum prefund for a single session UserOperation without a paymaster. */
export function buildFeeProfile(options: { profile: "local-zero-fee" } | RealisticOptions) {
  const profile = parseFeeProfile(options.profile);
  const gas = options.profile === "local-zero-fee" ? {
    verificationGasLimit: 3_000_000n, callGasLimit: CALL_GAS_LIMIT,
    maxPriorityFeePerGas: 0n, maxFeePerGas: 0n,
  } : realisticGas(options);
  const accountGasLimits = packAccountGasLimits(gas.verificationGasLimit, gas.callGasLimit);
  const gasFees = packGasFees(gas.maxPriorityFeePerGas, gas.maxFeePerGas);
  // Use an all-nonzero word for the field being estimated to bound its own calldata cost.
  const preVerificationGas = options.profile === "local-zero-fee" ? 70_000n : estimatePreVerificationGas(
    options.serializeHandleOps({ accountGasLimits, gasFees, preVerificationGas: (1n << 256n) - 1n }),
  );
  const requiredPrefund = (preVerificationGas + gas.verificationGasLimit + gas.callGasLimit) * gas.maxFeePerGas;
  const mempoolClass = gas.verificationGasLimit < MAX_VERIFICATION_GAS
    ? "standard-erc7562" : "non-standard-high-verification-gas";
  return { profile, ...gas, accountGasLimits, preVerificationGas, gasFees, requiredPrefund, mempoolClass };
}
