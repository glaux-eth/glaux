// SPDX-License-Identifier: MIT

/**
 * Offline sweep to a Glaux v0.6.0 (k1) vault.
 * Run from sdk with node --import tsx examples/eoa-sweep-demo.ts --dry-run
 *
 * All balances, gas limits and sponsorship are hypothetical. Never fund these public test accounts.
 * A plain EOA cannot execute the batch. A wallet would first need compatible EIP-7702 code
 * and a fresh plan pinned to that delegate. This example never signs or contacts a provider.
 */
import { resolve } from "node:path";
import { fileURLToPath } from "node:url";

import {
  type Address, type PlanSponsoredVaultSweepParams, type SponsoredSweepPlan,
  KIND_SECP256K1_RAW, TESTNET_CANDIDATE_K1_MANIFEST, V060_CANDIDATE_INIT_HASH, ZERO_WORD,
  bytesToHex, encodeBirthSegment, encodeGlauxEntryCalldata, packAccountGasLimits,
  planSponsoredVaultSweep, slotHash, verifyAddressClaim, verifySponsoredSweepReceipt,
} from "../src/index.js";
import { erc20TransferData } from "../src/migration.js";
import { EIP7708_SYSTEM_ADDRESS } from "../src/preflightGuards.js";
import { addressWord, hashText, readPlainObject, uintWord } from "../src/strict.js";

// Public addresses and compact possession proofs from the four-seat fanout fixture.
// All four seats prove possession at birth. Any two can later authorize a spend.
const seats = [
  ["0x1a642f0e3c3af545e7acbd38b07251b3990914f1",
    "0x61539a2bc4428eb6b363c5a8277fc1eabb39b10829cdf0cb248e2a191f8467f6",
    "0x8382d10631a22c63202fffe2df60f55061c38f1774b62f63d21ff39568cd7a02"],
  ["0x5050a4f4b3f9338c3472dcc01a87c76a144b3c9c",
    "0xc9b2af49f5e81e5c0aaac713fb0adbc1703c743ba37366d6f4872df23c5d556c",
    "0xde4ab661ac612986e62b09ab85bb6964099a8b95d7ee64a572cdcea048ffe9cd"],
  ["0x3325a78425f17a7e487eb5666b2bfd93abb06c70",
    "0x1d7f09306360e8c32214e4e45411cb387e0c27516c994ff705476333710d01b3",
    "0x6524f75f097f651713ab412536db920d1cf2f27b9744f8d14e71bb9cfef522fe"],
  ["0xc48b812bb43401392c037381aca934f4069c0517",
    "0x8279137b542f8540ac2cbb3d7fdcbb9e0f32b380a30d15d900f83841c83c8fe8",
    "0x03f9730245146989ed655c2f974522cd73e5374158f02356bd800ac9efaf6eb9"],
] as const;

function prepareVault() {
  const kind = KIND_SECP256K1_RAW;
  const curveProofs = seats.map(([key, r, s]) => ({ key: { kind, key }, sig: { kind, r, s } } as const));
  const opening = {
    n: seats.length, slotHashes: seats.map(([key]) => slotHash(kind, key)),
    pqEpoch: 0, keyIds: [ZERO_WORD, ZERO_WORD, ZERO_WORD, ZERO_WORD], salt: ZERO_WORD,
  };
  const birth = { opening, curveProofs, pqProofs: [] };
  const { addresses } = TESTNET_CANDIDATE_K1_MANIFEST;
  // The verifier derives the CREATE2 address and checks each proof against it.
  const claim = verifyAddressClaim(bytesToHex(encodeBirthSegment(birth)), {
    accountImpl: addresses.I, initHash: V060_CANDIDATE_INIT_HASH,
    expect: { curveKeys: curveProofs.map(proof => proof.key) },
  });
  if (claim.status !== "VERIFIED" || claim.n !== 4) throw new Error("Invalid demo vault birth");
  return {
    address: claim.address, threshold: 2, seats: claim.n, birthProofsChecked: claim.proofs_checked,
    deployer: claim.deployer, salt: claim.commitment, initCodeHash: claim.init_hash,
    // GlauxEntry can deploy and initialize the funded clone in a separate transaction.
    optionalDeployment: {
      to: addresses.Entry, value: 0n,
      data: bytesToHex(encodeGlauxEntryCalldata({ c: claim.commitment, birth, accountCallData: "0x" })),
    },
  };
}

const paymaster: Address = `0x${"45".repeat(20)}`;
const sponsorGas = { paymasterVerificationGasLimit: 30_000n, paymasterPostOpGasLimit: 20_000n };
const paymasterLimits = packAccountGasLimits(sponsorGas.paymasterVerificationGasLimit, sponsorGas.paymasterPostOpGasLimit);

/** Synthetic operation-scoped evidence for the Glamsterdam EIP-7708 guard. */
function simulatedReceipt(plan: SponsoredSweepPlan, nativeAmountWei: bigint) {
  const topics = [
    hashText("Transfer(address,address,uint256)"),
    bytesToHex(addressWord(plan.source)), bytesToHex(addressWord(plan.destination)),
  ];
  const logs = plan.netExpectedTransfers.map(transfer => ({
    address: transfer.kind === "native" ? EIP7708_SYSTEM_ADDRESS : transfer.token,
    topics, data: bytesToHex(uintWord(transfer.amount)),
  }));
  // ETH is measured by the balance delta, even when a native Transfer log exists.
  return {
    userOpHash: plan.userOpHash, success: true, finalAccountCode: "0x",
    receipt: { status: 1, logs }, recipientBalanceBefore: 0n,
    recipientBalanceAfter: nativeAmountWei,
  } as const;
}

const fields = [
  "source", "destination", "nativeAmountWei", "erc20Transfers", "maxFeeWei", "maxPriorityFeePerGas",
] as const;
type DemoOptions = Partial<Pick<PlanSponsoredVaultSweepParams, typeof fields[number]>>;

/** Only public transfer inputs and fee limits may vary. The vault and sponsor stay pinned. */
export function buildSweepDemo(options: DemoOptions = {}) {
  const {
    source = `0x${"ea".repeat(20)}`, destination = "0x9aa6a46a0ed45dfcc7e2af171d15a617c4b15b16",
    nativeAmountWei = 100_000_000_000_000_001n,
    erc20Transfers = [
      { token: `0x${"ab".repeat(20)}`, amount: 25_000_000n },
      { token: `0x${"cd".repeat(20)}`, amount: 3_000_000_000_000_000_000n },
    ],
    maxFeeWei = 1_000_000_000_000_000n, maxPriorityFeePerGas = 100_000_000n,
  } = readPlainObject(options, fields, "options", "an offline sweep") as DemoOptions;
  const vault = prepareVault();
  const gas = {
    verificationGasLimit: 100_000n, callGasLimit: 200_000n, preVerificationGas: 50_000n,
    maxFeePerGas: 2_000_000_000n, maxPriorityFeePerGas, maxFeeWei,
  };
  const plan = planSponsoredVaultSweep({
    source, sourceCode: "0x", destination, expectedDestination: vault.address, destinationCode: "0x",
    chainId: 31337, entryPointVersion: "0.8", nonce: 0, nativeAmountWei, erc20Transfers, ...gas,
    paymaster, paymasterAndData: `${paymaster}${paymasterLimits.slice(2)}`,
  });
  const calls = plan.netExpectedTransfers.map(transfer => transfer.kind === "erc20"
    ? { kind: transfer.kind, to: transfer.token, value: 0n, data: erc20TransferData(plan.destination, transfer.amount) }
    : { kind: transfer.kind, to: plan.destination, value: transfer.amount, data: "0x" });
  const evidence = simulatedReceipt(plan, BigInt(nativeAmountWei));
  return {
    mode: "dry-run", offline: true, broadcast: false,
    protocolVersion: "v0.6.0 (k1)",
    notice: "Unfunded test EOA. Private keys and broadcast are refused. This draft requires replanning with a pinned EIP-7702 delegate.",
    vault, calls, plan,
    sponsorship: {
      paymaster, ...gas, ...sponsorGas, feeHeadroomWei: BigInt(maxFeeWei) - plan.worstCaseFeeWei,
    },
    simulatedReceipt: evidence,
    simulatedVerdict: verifySponsoredSweepReceipt(plan, evidence),
  };
}

export function serializeSweepDemo(report: ReturnType<typeof buildSweepDemo>): string {
  return JSON.stringify(report, (_, value) => typeof value === "bigint" ? value.toString() : value, 2);
}

if (process.argv[1] && fileURLToPath(import.meta.url) === resolve(process.argv[1])) {
  if (process.argv.length !== 3 || process.argv[2] !== "--dry-run") {
    console.error("Offline demo accepts only --dry-run. Private keys, RPC and broadcast are refused.");
    process.exitCode = 1;
  } else {
    console.log(serializeSweepDemo(buildSweepDemo()));
  }
}
