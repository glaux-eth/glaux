// SPDX-License-Identifier: MIT

/**
 * The entry point `@glaux-eth/sdk/viem`: the account as a viem `SmartAccount`, and a bundler client over `fetch`.
 *
 * Its types are structural and it does not depend on viem, at run time or in its declarations.
 */

export {
  type GlauxSignaturePurpose,
  type GlauxViemCall,
  type GlauxViemClient,
  type GlauxViemSmartAccount,
  type ToGlauxViemSmartAccountOptions,
  toGlauxViemSmartAccount,
} from "./account.js";
export {
  type GlauxBundlerClient,
  type GlauxBundlerClientOptions,
  type GlauxBundlerErrorKind,
  type GlauxFetch,
  type GlauxFetchInit,
  type GlauxFetchResponse,
  type GlauxUserOperationByHash,
  type GlauxUserOperationGasEstimate,
  type GlauxUserOperationReceipt,
  type WaitForUserOperationReceiptParams,
  GlauxBundlerError,
  createGlauxBundlerClient,
} from "./bundler.js";
export type { GlauxSignableMessage, GlauxTypedData, GlauxTypedDataField } from "./messages.js";
export type {
  GlauxUserOperationInput,
  GlauxViemUserOperation,
  GlauxViemUserOperationBody,
  GlauxViemUserOperationDraft,
  GlauxViemUserOperationGas,
} from "./userOperation.js";
