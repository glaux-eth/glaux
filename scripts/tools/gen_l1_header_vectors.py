#!/usr/bin/env python3
"""Rebuild and hash-check execution headers from eth_getBlockByNumber.

Run as `python3 -m scripts.tools.gen_l1_header_vectors --help` from the repository root.
"""

import argparse
import json
from pathlib import Path
from urllib.request import Request, urlopen

from scripts.tools.verify_l1_l2_proof import encode_rlp, hx, rlp_uint, verify_l1_origin_header

FIELDS = (
    "parentHash", "sha3Uncles", "miner", "stateRoot", "transactionsRoot", "receiptsRoot",
    "logsBloom", "difficulty", "number", "gasLimit", "gasUsed", "timestamp", "extraData",
    "mixHash", "nonce", "baseFeePerGas", "withdrawalsRoot", "blobGasUsed", "excessBlobGas",
    "parentBeaconBlockRoot", "requestsHash", "blockAccessListHash", "slotNumber",
)
QUANTITIES = {
    "difficulty", "number", "gasLimit", "gasUsed", "timestamp", "baseFeePerGas",
    "blobGasUsed", "excessBlobGas", "slotNumber",
}


def rpc(url: str, method: str, params: list):
    body = json.dumps({"jsonrpc": "2.0", "id": 1, "method": method, "params": params}).encode()
    request = Request(url, data=body, headers={"Content-Type": "application/json"})
    with urlopen(request, timeout=30) as response:
        result = json.load(response)
    if "error" in result or result.get("result") is None:
        raise ValueError(f"{method} returned no result")
    return result["result"]


def header_vector(block: dict) -> dict:
    """Encode the RPC header fields in order, and verify against the reported block hash."""
    data = []
    seen_absent = False
    for index, name in enumerate(FIELDS):
        value = block.get(name)
        if value is None:
            if index < 15:
                raise ValueError(f"missing header field {name}")
            seen_absent = True
            continue
        if seen_absent:
            raise ValueError(f"missing optional header field preceding {name}")
        data.append(rlp_uint(int(value, 16)) if name in QUANTITIES else bytes.fromhex(value.removeprefix("0x")))
    rlp = encode_rlp(data)
    opened = verify_l1_origin_header(rlp, bytes.fromhex(block["hash"].removeprefix("0x")))
    return {
        "number": opened.number,
        "hash": hx(opened.block_hash),
        "stateRoot": hx(opened.state_root),
        "timestamp": opened.timestamp,
        "rlp": hx(rlp),
    }


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    source = parser.add_mutually_exclusive_group(required=True)
    source.add_argument("--rpc", help="Ethereum JSON-RPC endpoint (eth_getBlockByNumber)")
    source.add_argument("--response", type=Path, help="Recorded JSON-RPC response")
    parser.add_argument("--block", type=int, help="Block number for --rpc")
    parser.add_argument("--output", required=True, type=Path)
    args = parser.parse_args()
    if args.rpc is not None:
        if args.block is None or args.block < 0:
            parser.error("--rpc requires a nonnegative --block")
        block = rpc(args.rpc, "eth_getBlockByNumber", [hex(args.block), False])
        if int(block["number"], 16) != args.block:
            raise ValueError("RPC returned a different block number")
    else:
        block = json.loads(args.response.read_text(encoding="utf-8"))["result"]
    vector = header_vector(block)
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(vector, indent=2) + "\n", encoding="utf-8")


if __name__ == "__main__":
    main()
