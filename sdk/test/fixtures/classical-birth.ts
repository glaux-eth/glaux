// SPDX-License-Identifier: MIT

import {
  type Hex32, Secp256k1RawSigner, ZERO_WORD, birthDigest, bytesToHex, create2Address,
  encodeBirthSegment, hashOpeningCommitment,
} from "../../src/index.js";

/** Re-sign for each deployment since the CREATE2 address is part of every proof. */
export async function classicalBirth(initHash: Hex32) {
  const signers = [1, 2, 3].map(tag => new Secp256k1RawSigner(new Uint8Array(32).fill(tag)));
  const slotHashes = signers.map(s => s.slotHash);
  const opening = { n: 3, slotHashes, pqEpoch: 0, keyIds: [ZERO_WORD, ZERO_WORD, ZERO_WORD, ZERO_WORD], salt: ZERO_WORD };
  const commitment = hashOpeningCommitment(opening);
  const account = create2Address(commitment, initHash);
  const curveProofs = await Promise.all(signers.map(async (s, i) => ({
    key: { kind: s.kind, key: s.key },
    sig: await s.signDigest(birthDigest(account, commitment, i, s.slotHash)),
  })));
  const birthSegment = bytesToHex(encodeBirthSegment({ opening, curveProofs, pqProofs: [] }));
  return { account, commitment, birthSegment, signers, slotHashes, curveProofs };
}
