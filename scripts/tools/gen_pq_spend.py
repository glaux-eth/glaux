"""Regenerate the signed benchmark inputs with python -m scripts.tools.gen_pq_spend.

Without arguments the command rewrites `test/gas/cells/pq-spend.json` for chain 31337, exactly as before.
`--chain-id INT` binds every `pqSpend` row to another EVM chain; it then needs `--out FILE`, so that the chain 31337
benchmark fixture is never overwritten with inputs for another chain.
"""

import argparse
import json
import sys
from pathlib import Path

from eth_utils import keccak

from scripts.oracle.gen_birthpq import OpenSSL

#: Chain of the committed benchmark fixture (Anvil and Foundry default).
DEFAULT_CHAIN_ID = 31337
DEFAULT_OUT = Path("test/gas/cells/pq-spend.json")
MAX_CHAIN_ID = 2**256 - 1


def word(value):
    return value.to_bytes(32, "big")


def require_chain_id(chain_id):
    """Return `chain_id` when it is an exact positive `uint256`; raise otherwise."""
    if type(chain_id) is not int:
        raise TypeError(f"chain_id must be int, not {type(chain_id).__name__}")
    if not 0 < chain_id <= MAX_CHAIN_ID:
        raise ValueError("chain_id must be a positive uint256")
    return chain_id


def calls(count, token):
    hashes = b""
    wire = bytes([count])
    for index in range(count):
        recipient = 0xB000 + index
        target = 0xCAFE if token else recipient
        data = bytes.fromhex("a9059cbb") + word(recipient) + word(1) if token else b""
        value = b"" if token else b"\x01"
        tag = keccak(text="GlauxCall(address to,uint256 value,uint32 minCallGas,bytes32 dataHash)")
        hashes += keccak(tag + word(target) + word(int(not token)) + word(100000) + keccak(data))
        wire += word(target)[12:] + bytes([len(value)]) + value + word(100000)[28:] + word(len(data))[29:] + data
    return keccak(hashes), wire


def generate(signer, chain_id=DEFAULT_CHAIN_ID):
    require_chain_id(chain_id)
    nick = bytes.fromhex("4e59b44847b379578588920ca78fbf26c0b4956c")
    # GlauxAccount (I) from deploy/glaux-k2-testnet-candidate.json.
    impl = bytes.fromhex("515cb09D86E877D03A4eFd7cABA6de408d3b5C62")
    init = bytes.fromhex("3d603480600a3d3981f33615603257363d3d373d3d3d363d73") + impl
    init += bytes.fromhex("5af43d82803e903d91603057fd5bf35b00")
    init_hash = keccak(init)
    seeds = [bytes([i]) * 48 for i in (1, 2, 3)]
    opening = word(1)[28:] + b"".join(keccak(signer.key(seed)) for seed in seeds) + word(0)
    root = keccak(b"\x12" + opening)

    def proofs(struct, salt=0):
        account = keccak(b"\xff" + nick + word(salt) + init_hash)[12:]
        digest = keccak(b"\x19\x00" + account + keccak(struct))
        pair = b""
        for index in (0, 1):
            pk, sig = signer.sign(seeds[index], digest)
            if not signer.verify(pk, digest, sig):
                raise ValueError("invalid signature")
            pair += bytes([index]) + pk + sig
        return pair

    migra = keccak(text="GlauxMigra(bytes32 pqRoot,address module,bytes32 moduleCodeHash,bytes32 initPolicyHash)")
    body = b"\x00" + opening + bytes(84) + proofs(migra + root + bytes(96), salt=1)
    rows = {"root": root, "migra_0_0": keccak(text="glaux.migra")[:4] + body}
    spend = keccak(text="GlauxPqSpend(bytes32 pqRoot,uint256 chainId,uint64 nonce,uint40 validUntil,bytes32 callsHash)")
    expiry = word(2**40 - 1)
    for asset, counts in (("eth", (1, 2, 5, 10)), ("erc20", (1, 5))):
        for count in counts:
            hashed, wire = calls(count, asset == "erc20")
            pair = proofs(spend + root + word(chain_id) + word(0) + expiry + hashed)
            rows[f"pq_spend_{asset}_{count}"] = keccak(text="glaux.pqSpend")[:4] + expiry[-5:] + opening + pair + wire
    return {key: "0x" + value.hex() for key, value in rows.items()}


def _chain_id_argument(text):
    """Parse a decimal chain ID for argparse."""
    try:
        return require_chain_id(int(text, 10))
    except (TypeError, ValueError):
        raise argparse.ArgumentTypeError("--chain-id must be a positive decimal uint256") from None


def main(argv=None, backend=OpenSSL):
    """Write the benchmark rows and return the exit code. `backend` is the SLH signer context manager."""
    parser = argparse.ArgumentParser(description="Regenerate the signed pqSpend benchmark inputs.", allow_abbrev=False)
    parser.add_argument(
        "--chain-id",
        type=_chain_id_argument,
        default=DEFAULT_CHAIN_ID,
        metavar="INT",
        help=f"chain ID bound into every pqSpend digest (default: {DEFAULT_CHAIN_ID})",
    )
    parser.add_argument(
        "--out", type=Path, default=None, metavar="FILE", help=f"output JSON (default: {DEFAULT_OUT}, chain 31337 only)"
    )
    args = parser.parse_args(argv)
    out = args.out
    if out is None:
        if args.chain_id != DEFAULT_CHAIN_ID:
            parser.error(f"--out is required with --chain-id {args.chain_id}: {DEFAULT_OUT} holds chain 31337 inputs")
        out = DEFAULT_OUT
    elif args.chain_id != DEFAULT_CHAIN_ID:
        fixture = Path(__file__).resolve().parents[2] / DEFAULT_OUT
        if out.resolve() == fixture.resolve() or (out.exists() and fixture.exists() and out.samefile(fixture)):
            parser.error(f"--out must differ from {DEFAULT_OUT} for chain {args.chain_id}")
    with backend() as signer:
        rows = generate(signer, args.chain_id)
    out.write_text(json.dumps(rows, indent=2) + "\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
