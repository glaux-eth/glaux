#!/usr/bin/env python3
"""Generate a keystore enrollment fixture from a local Anvil execution client.

Run after `forge build --offline` with a fresh local Anvil in automine mode.
Use `python3 -m scripts.tools.gen_l1_l2_e2e_vector --help` for options.
"""

import argparse
import json
from pathlib import Path

from eth_abi import encode

from scripts.tools import verify_l1_l2_proof as vp
from scripts.tools.gen_l1_header_vectors import header_vector, rpc


def unhex(value: str) -> bytes:
    return bytes.fromhex(value.removeprefix("0x"))


def send(url: str, sender: str, data: bytes, to: str | None = None) -> dict:
    transaction = {"from": sender, "data": vp.hx(data)}
    if to is not None:
        transaction["to"] = to
    tx_hash = rpc(url, "eth_sendTransaction", [transaction])
    receipt = rpc(url, "eth_getTransactionReceipt", [tx_hash])
    if receipt["status"] != "0x1":
        raise ValueError("Anvil fixture transaction reverted")
    return receipt


def creation(out: Path, source: str, contract: str) -> bytes:
    artifact = json.loads((out / source / f"{contract}.json").read_text(encoding="utf-8"))
    return unhex(artifact["bytecode"]["object"])


def generate(url: str, out: Path) -> dict:
    if not rpc(url, "web3_clientVersion", []).lower().startswith("anvil/"):
        raise ValueError("this generator requires Anvil")
    sender = rpc(url, "eth_accounts", [])[0]
    chain_id = int(rpc(url, "eth_chainId", []), 16)
    verifier_init = creation(out, "GlauxKeystoreL1L2.t.sol", "KeystoreSlhDouble")
    verifier = send(url, sender, verifier_init)["contractAddress"]
    verifier_hash = vp.keccak(unhex(rpc(url, "eth_getCode", [verifier, "latest"])))
    implementation = unhex(sender)
    profile_hash = vp.keccak(b"glaux.l1-l2.anvil.profile")
    anchor_args = encode(
        ["address", "bytes32", "address", "bytes32"],
        [verifier, verifier_hash, sender, profile_hash],
    )
    anchor_init = creation(out, "GlauxKeystoreAnchor.sol", "GlauxKeystoreAnchor")
    anchor_address = send(url, sender, anchor_init + anchor_args)["contractAddress"]
    anchor = unhex(anchor_address)

    pks = [vp.fixture_pk(1), vp.fixture_pk(2)]
    key_ids = [vp.key_id(pk) for pk in pks] + [vp.ZERO32, vp.ZERO32]
    root = vp.pq_root(1, key_ids)
    birth = vp.commit_pq_birth(vp.commit_x(root, vp.ZERO32), *vp.ZERO_POLICY)
    init_hash = vp.init_hash(implementation)
    account = vp.create2_account(birth, init_hash)
    domain = vp.domain_hash(1, chain_id, anchor, account, profile_hash, birth, init_hash)
    state = vp.State(True, 1, root)
    commitment = vp.commitment_c0(domain, vp.fold_history(domain, state, ()), state)
    digest = vp.consent_digest(domain, commitment)
    consent = [(seat, pk, vp.fixture_signature(pk, digest)) for seat, pk in enumerate(pks)]
    birth_type = "(uint8,bytes32[4],address,bytes32,bytes32,bytes32[4])"
    vote_type = "(uint8,bytes32,bytes)[2]"
    selector = vp.keccak(f"enroll(address,{birth_type},{vote_type})".encode())[:4]
    module, module_code_hash, init_policy_hash = vp.ZERO_POLICY
    packet = (0, [vp.ZERO32] * 4, vp.hx(module), module_code_hash, init_policy_hash, key_ids)
    enrollment = selector + encode(["address", birth_type, vote_type], [vp.hx(account), packet, consent])
    enrolled = send(url, sender, enrollment, anchor_address)

    height = enrolled["blockNumber"]
    header = header_vector(rpc(url, "eth_getBlockByNumber", [height, False]))
    slot = vp.hx(vp.anchor_storage_key(account))
    proof = rpc(url, "eth_getProof", [anchor_address, [slot], height])
    code_hash = vp.keccak(unhex(rpc(url, "eth_getCode", [anchor_address, height])))
    account_proof = proof["accountProof"]
    storage_proof = proof["storageProof"][0]["proof"]
    vp.verify_eth_account_and_storage_proof(
        state_root=unhex(header["stateRoot"]),
        anchor=anchor,
        expected_anchor_codehash=code_hash,
        account=account,
        account_proof=[unhex(node) for node in account_proof],
        storage_proof=[unhex(node) for node in storage_proof],
        expected_word=vp.head_word(domain, commitment, header["timestamp"]),
        written_at=header["timestamp"],
        execution_timestamp=header["timestamp"],
    )
    return {
        "l1ChainId": chain_id,
        "anchor": vp.hx(anchor),
        "anchorCodeHash": vp.hx(code_hash),
        "profileHash": vp.hx(profile_hash),
        "initHash": vp.hx(init_hash),
        "account": vp.hx(account),
        "opening": {
            "birthCommitment": vp.hx(birth),
            "revocationEpoch": 0,
            "prevCheckpointHash": vp.hx(vp.ZERO32),
            "prevModePq": False,
            "prevPqEpoch": 0,
            "prevPqRoot": vp.hx(vp.ZERO32),
            "modePq": True,
            "pqEpoch": 1,
            "pqRoot": vp.hx(root),
            "updatedAt": header["timestamp"],
        },
        "execution": header,
        "accountProof": account_proof,
        "storageProof": storage_proof,
    }


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--port", type=int, default=8545, help="Local Anvil HTTP port")
    parser.add_argument("--out", type=Path, default=Path("out"), help="Foundry artifacts directory")
    parser.add_argument("--output", type=Path, default=Path("test/vectors/l1-l2-e2e/anvil.json"))
    args = parser.parse_args()
    fixture = generate(f"http://127.0.0.1:{args.port}", args.out)
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(fixture, indent=2) + "\n", encoding="utf-8")


if __name__ == "__main__":
    main()
