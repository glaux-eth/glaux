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

function encodeCall(signature: string, ...words: readonly Uint8Array[]): Hex {
  return `${selectorOf(signature)}${bytesToHex(concatBytes(...words)).slice(2)}`;
}

/** Reproduce GlauxStagioniEscrow.commitmentOf on the given chain and escrow. */
export function stagioniCommitment(params: StagioniCommitmentParams): Hex32 {
  return bytesToHex(
    keccak_256(
      concatBytes(
        uintWord(10 * WORD_LENGTH),
        uintWord(toUint(params.chainId, 256, "chainId")),
        address(params.escrow, "escrow"),
        address(params.account, "account"),
        uintWord(toUint(params.id, 256, "id")),
        address(params.asset, "asset"),
        uintWord(toUint(params.amount, 256, "amount")),
        uintWord(toUint(params.maturity, 64, "maturity")),
        address(params.beneficiary, "beneficiary"),
        toBytes(params.salt, "salt", WORD_LENGTH),
        DOMAIN_TAIL,
      ),
    ),
  );
}

export function encodeStagioniConfigureTranchesCalldata(configs: readonly StagioniTrancheConfig[]): Hex {
  const entries = new Uint8Array(configs.length * 2 * WORD_LENGTH);
  for (const [index, config] of configs.entries()) {
    const offset = index * 2 * WORD_LENGTH;
    entries.set(uintWord(toUint(config.id, 256, "id")), offset);
    entries.set(toBytes(config.commitment, "commitment", WORD_LENGTH), offset + WORD_LENGTH);
  }
  return encodeCall("configureTranches((uint256,bytes32)[])", uintWord(WORD_LENGTH), uintWord(configs.length), entries);
}

/** For ETH pass the zero asset address and attach `reserve` as the call value. For tokens approve the escrow first. */
export function encodeStagioniFundTrancheCalldata(id: UintLike, asset: Address, reserve: UintLike): Hex {
  return encodeCall(
    "fundTranche(uint256,address,uint256)",
    uintWord(toUint(id, 256, "id")),
    address(asset, "asset"),
    uintWord(toUint(reserve, 256, "reserve")),
  );
}

export function encodeStagioniHeartbeatRenewAllCalldata(): Hex {
  return encodeCall("heartbeatRenewAll()");
}

export function encodeStagioniVetoClaimCalldata(id: UintLike): Hex {
  return encodeCall("vetoClaim(uint256)", uintWord(toUint(id, 256, "id")));
}

export function encodeStagioniOpenClaimCalldata(opening: StagioniOpening): Hex {
  return encodeCall(
    "openClaim(address,uint256,uint256,uint64,address,bytes32)",
    address(opening.account, "account"),
    uintWord(toUint(opening.id, 256, "id")),
    uintWord(toUint(opening.amount, 256, "amount")),
    uintWord(toUint(opening.maturity, 64, "maturity")),
    address(opening.beneficiary, "beneficiary"),
    toBytes(opening.salt, "salt", WORD_LENGTH),
  );
}

export function encodeStagioniFinalizeClaimCalldata(account: Address, id: UintLike): Hex {
  return encodeCall("finalizeClaim(address,uint256)", address(account, "account"), uintWord(toUint(id, 256, "id")));
}

export function encodeStagioniRevokeOrReclaimTrancheCalldata(id: UintLike): Hex {
  return encodeCall("revokeOrReclaimTranche(uint256)", uintWord(toUint(id, 256, "id")));
}
