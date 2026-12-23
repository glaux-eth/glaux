// SPDX-License-Identifier: MIT

import assert from "node:assert/strict";
import { describe, it } from "node:test";

import {
  type Hex,
  type StagioniCommitmentParams,
  CodecError,
  ZERO_ADDRESS,
  encodeStagioniConfigureTranchesCalldata,
  encodeStagioniFinalizeClaimCalldata,
  encodeStagioniFundTrancheCalldata,
  encodeStagioniHeartbeatRenewAllCalldata,
  encodeStagioniOpenClaimCalldata,
  encodeStagioniRevokeOrReclaimTrancheCalldata,
  encodeStagioniVetoClaimCalldata,
  hexToBytes,
  stagioniCommitment,
} from "../src/index.js";
import { AbiReader, calldataBody } from "../src/strict.js";

// The Foundry testSdkCommitmentVector calls GlauxStagioniEscrow.commitmentOf with these inputs.
const opening = {
  chainId: 8453,
  escrow: "0x1111111111111111111111111111111111111111",
  account: "0x2222222222222222222222222222222222222222",
  id: (1n << 128n) + 9n,
  asset: "0x3333333333333333333333333333333333333333",
  amount: 100_000_000_000_000_000_045n,
  maturity: (1n << 64n) - 1n,
  beneficiary: "0x4444444444444444444444444444444444444444",
  salt: "0x000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f",
} as const satisfies StagioniCommitmentParams;
const commitment = "0x155229110ed9158639cf99157aa9a001015e19e28595a4af2b6a17b3d72bdd03";

function decode(data: Hex, selector: Hex, length: number): AbiReader {
  const body = calldataBody(data, selector, "Stagioni calldata");
  assert.equal(body.length, length);
  return new AbiReader(body, "Stagioni calldata");
}

describe("Stagioni commitment", () => {
  it("matches the Solidity commitmentOf vector", () => {
    assert.equal(stagioniCommitment(opening), commitment);
    assert.equal(stagioniCommitment({ ...opening, salt: hexToBytes(opening.salt) }), commitment);
  });

  it("binds the chain ID and escrow", () => {
    assert.notEqual(stagioniCommitment({ ...opening, chainId: 1 }), commitment);
    assert.notEqual(stagioniCommitment({ ...opening, escrow: opening.beneficiary }), commitment);
  });

  it("rejects malformed or out-of-range ABI fields", () => {
    assert.throws(() => stagioniCommitment({ ...opening, maturity: 1n << 64n }), CodecError);
    assert.throws(() => stagioniCommitment({ ...opening, chainId: Number.MAX_SAFE_INTEGER + 1 }), CodecError);
    assert.throws(() => stagioniCommitment({ ...opening, id: -1n }), CodecError);
    assert.throws(() => stagioniCommitment({ ...opening, salt: "0x00" }), CodecError);
    assert.throws(() => stagioniCommitment({ ...opening, escrow: "0x11" }), CodecError);
    assert.throws(() => encodeStagioniOpenClaimCalldata({ ...opening, maturity: 1n << 64n }), CodecError);
    assert.throws(() => encodeStagioniConfigureTranchesCalldata([{ id: 1, commitment: "0x00" }]), CodecError);
    assert.throws(() => encodeStagioniFundTrancheCalldata(1, opening.asset, 1n << 256n), CodecError);
  });
});

describe("Stagioni calldata", () => {
  it("round-trips configureTranches with two static tuples", () => {
    const configs = [{ id: opening.id, commitment }, { id: 0n, commitment: opening.salt }] as const;
    const body = decode(encodeStagioniConfigureTranchesCalldata(configs), "0x3948c057", 192);
    assert.equal(body.big(0), 32n);
    assert.equal(body.big(32), 2n);
    assert.deepEqual(
      [
        { id: body.big(64), commitment: body.bytes32(96) },
        { id: body.big(128), commitment: body.bytes32(160) },
      ],
      configs,
    );
    const empty = decode(encodeStagioniConfigureTranchesCalldata([]), "0x3948c057", 64);
    assert.equal(empty.big(0), 32n);
    assert.equal(empty.big(32), 0n);
  });

  it("round-trips fundTranche for ETH and ERC-20", () => {
    for (const asset of [ZERO_ADDRESS, opening.asset]) {
      const reserve = opening.amount + 1n;
      const body = decode(encodeStagioniFundTrancheCalldata(opening.id, asset, reserve), "0x18f1bc30", 96);
      assert.equal(body.big(0), opening.id);
      assert.equal(body.address(32, "asset"), asset);
      assert.equal(body.big(64), reserve);
    }
  });

  it("encodes heartbeatRenewAll without arguments", () => {
    assert.equal(encodeStagioniHeartbeatRenewAllCalldata(), "0x967a3725");
  });

  it("round-trips vetoClaim", () => {
    assert.equal(decode(encodeStagioniVetoClaimCalldata(opening.id), "0xe4e2b38a", 32).big(0), opening.id);
  });

  it("round-trips openClaim", () => {
    const body = decode(encodeStagioniOpenClaimCalldata(opening), "0xc6cb9e05", 192);
    assert.equal(body.address(0, "account"), opening.account);
    assert.equal(body.big(32), opening.id);
    assert.equal(body.big(64), opening.amount);
    assert.equal(body.uint(96, 64, "maturity"), opening.maturity);
    assert.equal(body.address(128, "beneficiary"), opening.beneficiary);
    assert.equal(body.bytes32(160), opening.salt);
  });

  it("round-trips finalizeClaim", () => {
    const body = decode(encodeStagioniFinalizeClaimCalldata(opening.account, opening.id), "0x2cd16fa4", 64);
    assert.equal(body.address(0, "account"), opening.account);
    assert.equal(body.big(32), opening.id);
  });

  it("round-trips revokeOrReclaimTranche", () => {
    assert.equal(decode(encodeStagioniRevokeOrReclaimTrancheCalldata(opening.id), "0x9c932c0f", 32).big(0), opening.id);
  });
});
