"""Rebuild public, deterministic fixtures from the repository root with
PYTHONPATH=. python test/modules/eip7851/vectors.py after forge build. Test identities only.
"""

import json
import subprocess
from pathlib import Path

from eth_abi import encode
from eth_keys import keys
from eth_utils import keccak

from scripts.oracle.glaux_oracle import slh


def num(n, size=32):
    return n.to_bytes(size, "big")


def selector(name):
    return keccak(text=name)[:4]


def module_hash(out):
    def artifact(name):
        return json.loads((Path(out) / f"{name}.sol/{name}.json").read_text())

    module = artifact("Glaux8151VouchModule")
    code = module["deployedBytecode"]
    runtime = bytearray.fromhex(code["object"][2:])
    pins = json.loads(Path(".github/tools/checks_hash_config.json").read_text())
    values = {
        "SELF": num(0x8151),
        "SLH_VERIFIER": num(int(pins["addresses"]["pre_canonical"]["V"], 16)),
        "SLH_VERIFIER_HASH": keccak(hexstr=artifact("GlauxSlhVerifier")["deployedBytecode"]["object"]),
    }
    contract = next(n for n in module["ast"]["nodes"] if n.get("name") == "Glaux8151VouchModule")
    names = {str(n["id"]): n["name"] for n in contract["nodes"] if n.get("mutability") == "immutable"}
    for key, refs in code["immutableReferences"].items():
        for ref in refs:
            assert ref["length"] == 32
            runtime[ref["start"] : ref["start"] + 32] = values[names[key]]
    return keccak(runtime)


def generate():
    # Forge coverage disables the optimizer, so that deployment needs separate proofs.
    build = [
        "forge", "build", "--offline", "--ast",
        "src/modules/Glaux8151VouchModule.sol", "src/GlauxSlhVerifier.sol",
    ]
    subprocess.run(build, check=True)
    subprocess.run(
        [
            *build,
            "--optimize",
            "false",
            "--optimizer-runs",
            "200",
            "--out",
            "cache/unoptv",
            "--cache-path",
            "cache/voucher",
        ],
        check=True,
    )
    signer = keys.PrivateKey(num(1))
    account = signer.public_key.to_canonical_address()
    pairs = [slh.keypair(bytes([i]) * 48) for i in (1, 2)]
    ids = [keccak(pk) for _, pk in pairs]
    opening = num(1, 4) + b"".join(ids) + bytes(64)
    root = keccak(b"\x12" + opening)
    vectors = {"root": root}

    def proof(i, body):
        sk, pk = pairs[i]
        digest = keccak(b"\x19\x00" + account + keccak(body))
        return num(i, 1) + pk + slh.sign(sk, digest)

    def quorum(body):
        return proof(0, body) + proof(1, body)

    def birth(policy):
        c = keccak(b"\x10\x00" + policy + keccak(b"\x11" + root + bytes(32)))
        tag = keccak(text="GlauxBirthPq(bytes32 config,uint8 index,bytes32 subject)")
        proofs = b"".join(proof(i, tag + c + num(i) + ids[i]) for i in range(2))
        return b"\0" + opening + bytes(32) + policy + proofs

    def spend(nonce, calls):
        hashes = wire = b""
        tag = keccak(text="GlauxCall(address to,uint256 value,uint32 minCallGas,bytes32 dataHash)")
        for to, value, data in calls:
            gas = 600_000
            hashes += keccak(tag + bytes(12) + to + num(value) + num(gas) + keccak(data))
            amount = num(value).lstrip(b"\0")
            wire += to + num(len(amount), 1) + amount + num(gas, 4) + num(len(data), 3) + data
        tag = keccak(
            text="GlauxPqSpend(bytes32 pqRoot,uint256 chainId,uint64 nonce,uint40 validUntil,bytes32 callsHash)"
        )
        expiry = 2_000_000_000
        pair = quorum(tag + root + num(31337) + num(nonce) + num(expiry) + keccak(hashes))
        return selector("glaux.pqSpend") + num(expiry, 5) + opening + pair + num(len(calls), 1) + wire

    vectors["birth"] = birth(bytes(84))
    vectors["canary"] = spend(0, [])
    vectors["transfer"] = spend(1, [(num(0xBEEF, 20), 12345, b"")])
    target = num(0x81510001, 20)
    digest = keccak(text="legacy multisig action")
    sig = signer.sign_msg_hash(digest)
    call = selector("vouchAndCall(bytes32,uint8,bytes32,bytes32,address,uint256,bytes)") + encode(
        ["bytes32", "uint8", "bytes32", "bytes32", "address", "uint256", "bytes"],
        [digest, sig.v + 27, num(sig.r), num(sig.s), target, 7, selector("execute()")],
    )
    vectors["vouch"] = spend(1, [(account, 0, call), (target, 0, selector("checkCleared()"))])
    # The relay digest is EIP-712 directly, without Glaux's compact-operation wrapper.
    domain_type = keccak(text="EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)")
    domain = keccak(domain_type + keccak(text="RelayableVouches") + keccak(text="1") + num(31337) + bytes(12) + account)
    entry = "Vouch(bytes32 hash,uint8 v,bytes32 r,bytes32 s)"
    auth_type = keccak(text="VouchAuthorization(Vouch[] vouches,uint256 deadline)" + entry)
    for name, vs in (("relay", [27, 28]), ("invalidV", [27, 29]), ("empty", [])):
        items = b"".join(keccak(keccak(text=entry) + num(i) + num(v) + num(2) + num(3)) for i, v in enumerate(vs))
        message = keccak(b"\x19\x01" + domain + keccak(auth_type + keccak(items) + num(100)))
        vectors[name + "Hash"] = message
        vectors[name] = opening + b"".join(
            num(i, 1) + pk + slh.sign(sk, message) for i, (sk, pk) in enumerate(pairs)
        )

    for suffix, out in (("", "out"), ("Coverage", "cache/unoptv")):
        policy = num(0x8151, 20) + module_hash(out) + bytes(32)
        vectors["moduleBirth" + suffix] = birth(policy)
        tag = keccak(
            text="GlauxPqModule(bytes32 pqRoot,uint32 moduleEpoch,address module,"
            "bytes32 moduleCodeHash,bytes32 initPolicyHash)"
        )
        pair = quorum(tag + root + num(1) + bytes(12) + policy)
        vectors["install" + suffix] = selector("glaux.pqSetModule") + opening + policy + pair
    Path("test/vectors/eip7851/eip7851.json").write_text(
        json.dumps({k: "0x" + v.hex() for k, v in vectors.items()}, indent=2) + "\n"
    )


if __name__ == "__main__":
    generate()
