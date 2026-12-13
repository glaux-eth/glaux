"""Regenerate the signed benchmark inputs with python -m scripts.tools.gen_pq_spend."""

import json
from pathlib import Path

from eth_utils import keccak

from scripts.oracle.gen_birthpq import OpenSSL


def word(value):
    return value.to_bytes(32, "big")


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


def generate(signer):
    nick = bytes.fromhex("4e59b44847b379578588920ca78fbf26c0b4956c")
    impl = bytes.fromhex("91cc8B13A3860F6b35DDb2E6860825E833b0dC06")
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
            pair = proofs(spend + root + word(31337) + word(0) + expiry + hashed)
            rows[f"pq_spend_{asset}_{count}"] = keccak(text="glaux.pqSpend")[:4] + expiry[-5:] + opening + pair + wire
    return {key: "0x" + value.hex() for key, value in rows.items()}


if __name__ == "__main__":
    with OpenSSL() as backend:
        Path("test/gas/cells/pq-spend.json").write_text(json.dumps(generate(backend), indent=2) + "\n")
