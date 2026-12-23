// SPDX-License-Identifier: MIT

import { keccak_256 } from "@noble/hashes/sha3";

import {
  type Address,
  type BytesLike,
  type Hex,
  type Hex32,
  type UintLike,
  WORD_LENGTH,
  bytesToHex,
  concatBytes,
  toBytes,
  toUint,
  utf8ToBytes,
} from "./bytes.js";
import { ZERO_ADDRESS } from "./constants.js";
import { CodecError } from "./errors.js";
import { addressWord, bytesTail, requireAddress, selectorOf, uintWord } from "./strict.js";

export interface StagioniOpening {
  readonly account: Address;
  readonly id: UintLike;
  readonly amount: UintLike;
  /** Inactivity duration in seconds. */
  readonly maturity: UintLike;
  readonly beneficiary: Address;
  readonly salt: BytesLike;
}

export interface StagioniCommitmentParams extends StagioniOpening {
  readonly chainId: UintLike;
  readonly escrow: Address;
  /** Use the zero address for ETH. */
  readonly asset: Address;
}

export interface StagioniTrancheConfig {
  readonly id: UintLike;
  readonly commitment: BytesLike;
}

const DOMAIN_TAIL = bytesTail(utf8ToBytes("STAGIONI"));

function address(value: Address, name: string): Uint8Array {
  return addressWord(requireAddress(value, name));
}

function nonzeroAddress(value: Address, name: string): Uint8Array {
  const result = requireAddress(value, name);
  if (result === ZERO_ADDRESS) {
    throw new CodecError(`${name} must not be the zero address`);
  }
  return addressWord(result);
}

function nonzeroUint(value: UintLike, bits: number, name: string): Uint8Array {
  const result = toUint(value, bits, name);
  if (result === 0n) {
    throw new CodecError(`${name} must not be zero`);
  }
  return uintWord(result);
}

function nonzeroWord(value: BytesLike, name: string): Uint8Array {
  const result = toBytes(value, name, WORD_LENGTH);
  if (result.every((byte) => byte === 0)) {
    throw new CodecError(`${name} must not be zero`);
  }
  return result;
}

function encodeCall(signature: string, ...words: readonly Uint8Array[]): Hex {
  return `${selectorOf(signature)}${bytesToHex(concatBytes(...words)).slice(2)}`;
}

/**
 * Reproduce GlauxStagioniEscrow.commitmentOf on the given chain and escrow.
 *
 * The escrow stores the commitment without checking its preimage, so a value that openClaim rejects would surface
 * only when the beneficiary tries to claim. Those values are refused here, although commitmentOf hashes them. A zero
 * salt is also refused: it can be opened, but it leaves the hidden terms open to guessing.
 */
export function stagioniCommitment(params: StagioniCommitmentParams): Hex32 {
  if (requireAddress(params.beneficiary, "beneficiary") === requireAddress(params.escrow, "escrow")) {
    throw new CodecError("beneficiary must not be the escrow");
  }
  return bytesToHex(
    keccak_256(
      concatBytes(
        uintWord(10 * WORD_LENGTH),
        nonzeroUint(params.chainId, 256, "chainId"),
        nonzeroAddress(params.escrow, "escrow"),
        nonzeroAddress(params.account, "account"),
        uintWord(toUint(params.id, 256, "id")),
        address(params.asset, "asset"),
        nonzeroUint(params.amount, 256, "amount"),
        nonzeroUint(params.maturity, 64, "maturity"),
        nonzeroAddress(params.beneficiary, "beneficiary"),
        nonzeroWord(params.salt, "salt"),
        DOMAIN_TAIL,
      ),
    ),
  );
}

/** Refuses an empty list, a repeated ID and a zero commitment, which the escrow rejects with InvalidConfig. */
export function encodeStagioniConfigureTranchesCalldata(configs: readonly StagioniTrancheConfig[]): Hex {
  if (configs.length === 0) {
    throw new CodecError("configs must not be empty");
  }
  const ids = new Set<bigint>();
  const entries = new Uint8Array(configs.length * 2 * WORD_LENGTH);
  for (const [index, config] of configs.entries()) {
    const offset = index * 2 * WORD_LENGTH;
    const id = toUint(config.id, 256, "id");
    if (ids.has(id)) {
      throw new CodecError(`id ${id} is repeated`);
    }
    ids.add(id);
    entries.set(uintWord(id), offset);
    entries.set(nonzeroWord(config.commitment, "commitment"), offset + WORD_LENGTH);
  }
  return encodeCall("configureTranches((uint256,bytes32)[])", uintWord(WORD_LENGTH), uintWord(configs.length), entries);
}

/** For ETH pass the zero asset address and attach `reserve` as the call value. For tokens approve the escrow first. */
export function encodeStagioniFundTrancheCalldata(id: UintLike, asset: Address, reserve: UintLike): Hex {
  return encodeCall(
    "fundTranche(uint256,address,uint256)",
    uintWord(toUint(id, 256, "id")),
    address(asset, "asset"),
    nonzeroUint(reserve, 256, "reserve"),
  );
}

export function encodeStagioniHeartbeatRenewAllCalldata(): Hex {
  return encodeCall("heartbeatRenewAll()");
}

export function encodeStagioniVetoClaimCalldata(id: UintLike): Hex {
  return encodeCall("vetoClaim(uint256)", uintWord(toUint(id, 256, "id")));
}

/** Accepts a zero salt, so a commitment made with one by another client can still be opened. */
export function encodeStagioniOpenClaimCalldata(opening: StagioniOpening): Hex {
  return encodeCall(
    "openClaim(address,uint256,uint256,uint64,address,bytes32)",
    nonzeroAddress(opening.account, "account"),
    uintWord(toUint(opening.id, 256, "id")),
    nonzeroUint(opening.amount, 256, "amount"),
    nonzeroUint(opening.maturity, 64, "maturity"),
    nonzeroAddress(opening.beneficiary, "beneficiary"),
    toBytes(opening.salt, "salt", WORD_LENGTH),
  );
}

export function encodeStagioniFinalizeClaimCalldata(account: Address, id: UintLike): Hex {
  return encodeCall("finalizeClaim(address,uint256)", address(account, "account"), uintWord(toUint(id, 256, "id")));
}

export function encodeStagioniRevokeOrReclaimTrancheCalldata(id: UintLike): Hex {
  return encodeCall("revokeOrReclaimTranche(uint256)", uintWord(toUint(id, 256, "id")));
}
