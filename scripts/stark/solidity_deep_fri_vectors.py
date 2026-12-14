# SPDX-License-Identifier: MIT
"""Rebuild local Solidity fixtures with python -m scripts.stark.solidity_deep_fri_vectors.

Experimental non-ZK preimage STARK. Openings can reveal the witness.
This does not prove SLH-DSA signatures. Never use it alone for authorization.
"""

import json
from dataclasses import replace
from unittest.mock import patch

from scripts.stark import deep_fri_prover as prover
from scripts.stark.deep_fri_verify import check_proof

# Poseidon2DeepFriIntegrationTest builds this from two operations on chain 31337.
INPUTS = bytes.fromhex("812838a4e171ddf029016f6f06695f12614cede69b2d5197dec3b7e2a7a11ef7")
VECTORS = prover.VECTORS.with_name("stark-deep-fri-integration.json")


def vectors():
    result = {"publicInputsHash": prover.hexstr(INPUTS)}
    for queries, bits in ((16, 0), (16, 8), (32, 4)):
        statement = replace(prover.example(queries, bits), public_inputs_hash=INPUTS)
        proof = prover.prove(statement, prover.EXAMPLE_WITNESS)
        check_proof(statement, proof)
        result[f"proof{queries}Grind{bits}"] = prover.hexstr(proof)

    # Recompute every downstream commitment, challenge and opening so a second
    # check cannot mask removal of the targeted check in the mutation campaign.
    quotient, deep = prover._quotient, prover._deep

    def shifted_quotient(*args):
        coefficients = quotient(*args)
        coefficients[0] += 1
        return coefficients

    for name, function, replacement, bits, reason in (
        ("badOod", "_quotient", shifted_quotient, 0, "OOD identity"),
        ("badDeep", "_deep", lambda *args: deep(*args) + 1, 0, "DEEP fold"),
        ("badWork", "_mine", lambda *_: bytes(8), 8, "invalid grinding nonce"),
    ):
        statement = prover.example(16, bits)
        with patch.object(prover, function, replacement):
            proof = prover.prove(statement, prover.EXAMPLE_WITNESS)
        try:
            check_proof(statement, proof)
        except ValueError as exc:
            if str(exc) != reason:
                raise
        else:
            raise AssertionError(f"accepted {name}")
        result[name] = prover.hexstr(proof)
    return result


if __name__ == "__main__":
    VECTORS.write_text(json.dumps(vectors(), indent=2) + "\n")
