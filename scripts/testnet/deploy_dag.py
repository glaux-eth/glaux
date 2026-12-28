"""Plan and deploy the six Glaux contracts through the NICK CREATE2 factory."""

import argparse
import json
import os
import re
import shlex
import subprocess
import sys
from collections.abc import Callable
from pathlib import Path
from tempfile import NamedTemporaryFile, TemporaryDirectory
from time import sleep
from typing import Any

from eth_utils import keccak

from scripts.testnet.manifest import SCHEMA, create2_address
from scripts.testnet.qualify_network import (
    DAG_ROLES,
    NICK,
    NICK_RUNTIME_BYTES,
    NICK_RUNTIME_KECCAK,
    RpcCall,
    RpcError,
    _check_code,
    _local_path,
    extract_manifest_nodes,
    http_rpc_call,
    read_chain_id,
    read_dag_node,
)
from scripts.tools.rpc_url import redact, validate_rpc_url
from scripts.tools.strict_json import loads

ROLES = (*DAG_ROLES, "E")
# Ethereum, Optimism, Arbitrum One, Base, Polygon, Scroll, Linea, ZKsync Era, Gnosis, Avalanche and BNB Smart Chain.
KNOWN_MAINNET_CHAIN_IDS = frozenset({1, 10, 42161, 8453, 137, 534352, 59144, 324, 100, 43114, 56})
POST_RECEIPT_CODE_ATTEMPTS = 3
POST_RECEIPT_CODE_RETRY_DELAY = 0.25
RECORD_FIELDS = {"chain_id", "manifest_schema", "canonical", "addresses", "tx_hashes", "verified_codehashes"}
HASH = re.compile(r"0x[0-9a-fA-F]{64}")
ACCOUNT_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]*")
RAW_KEY = re.compile(r"(?:0[xX])?[0-9a-fA-F]{64}")


class DeploymentError(Exception):
    """The chain state or a transaction prevented deployment."""


def _role(role: Any) -> Any:
    return "E" if role == "Entry" else role


def _matches(value: Any, expected: str) -> bool:
    return isinstance(value, str) and value.lower() == expected.lower()


def _manifest_nodes(manifest: Any) -> list[dict[str, str]]:
    nodes, _ = extract_manifest_nodes(manifest)
    if manifest.get("schema") != SCHEMA:
        raise ValueError(f"manifest schema must be {SCHEMA}")
    if type(manifest.get("canonical", False)) is not bool:
        raise ValueError("manifest canonical must be a boolean")
    dag = manifest.get("nick_dag")
    for section in (manifest, dag if isinstance(dag, dict) else {}):
        if not _matches(section.get("deployer", NICK), NICK):
            raise ValueError("manifest deployer must be the NICK factory")
    by_role = {_role(node["role"]): node for node in nodes}
    if len({node["address"].lower() for node in nodes}) != len(ROLES):
        raise ValueError("DAG nodes must have distinct addresses")
    return [dict(by_role[role], role=role) for role in ROLES]


def _deployment_nodes(manifest: Any) -> list[dict[str, str]]:
    nodes = _manifest_nodes(manifest)
    if manifest.get("deployable", True) is not True:
        raise ValueError("manifest is marked undeployable")
    steps = manifest.get("steps")
    if not isinstance(steps, list) or len(steps) != len(ROLES):
        raise ValueError("manifest must carry one deployment step per DAG node")
    by_role: dict[str, dict[str, Any]] = {}
    for step in steps:
        role = _role(step.get("role")) if isinstance(step, dict) else None
        if not isinstance(role, str) or role not in ROLES or role in by_role:
            raise ValueError("deployment steps must cover F, V, C, R, I and E exactly once")
        by_role[role] = step

    for node in nodes:
        role = node["role"]
        step = by_role[role]
        for field in ("address", "runtime_codehash"):
            if not _matches(step.get(field, node[field]), node[field]):
                raise ValueError(f"{role}: deployment step {field} differs from the DAG")
        if not _matches(step.get("to", NICK), NICK):
            raise ValueError(f"{role}: deployment step must target the NICK factory")
        calldata = step.get("calldata")
        if not isinstance(calldata, str) or re.fullmatch(r"0x[0-9a-fA-F]{66,}", calldata) is None or len(calldata) % 2:
            raise ValueError(f"{role}: deployment calldata must contain a 32-byte salt and non-empty initcode")
        raw = bytes.fromhex(calldata[2:])
        salt, initcode = raw[:32], raw[32:]
        if not _matches(create2_address(NICK, salt, initcode), node["address"]):
            raise ValueError(f"{role}: deployment calldata derives a different CREATE2 address")
        for field, expected in (("salt", salt), ("initcode_keccak", keccak(initcode))):
            encoded = "0x" + expected.hex()
            if not _matches(step.get(field, encoded), encoded):
                raise ValueError(f"{role}: deployment step {field} differs from the calldata")
        node["calldata"] = calldata.lower()
    return nodes


def _is_hash(value: Any) -> bool:
    return isinstance(value, str) and HASH.fullmatch(value) is not None


def validate_record(record: Any, manifest: dict[str, Any], *, expected_chain_id: int | None = None) -> None:
    """Raise ValueError if a chain record disagrees with the manifest or has unexpected fields."""
    nodes = _manifest_nodes(manifest)
    if not isinstance(record, dict) or record.keys() != RECORD_FIELDS:
        raise ValueError("chain record must contain exactly the deployment record fields")
    chain_id = record["chain_id"]
    if type(chain_id) is not int or chain_id <= 0:
        raise ValueError("record chain_id must be a positive integer")
    if expected_chain_id is not None and chain_id != expected_chain_id:
        raise ValueError(f"record chain_id {chain_id} differs from expected {expected_chain_id}")
    if record["manifest_schema"] != manifest["schema"] or record["canonical"] is not manifest.get("canonical", False):
        raise ValueError("record manifest_schema or canonical differs from the manifest")
    for field, pin in (("addresses", "address"), ("verified_codehashes", "runtime_codehash")):
        values = record[field]
        if not isinstance(values, dict) or values.keys() != set(ROLES):
            raise ValueError(f"record {field} must cover F, V, C, R, I and E")
        if any(not _matches(values[node["role"]], node[pin]) for node in nodes):
            raise ValueError(f"record {field} differs from the manifest")
    hashes = record["tx_hashes"]
    if not isinstance(hashes, dict) or any(role not in ROLES or not _is_hash(tx) for role, tx in hashes.items()):
        raise ValueError("record tx_hashes must map DAG roles to 32-byte transaction hashes")


def _read_node(call: Callable[[str, list[Any]], Any], node: dict[str, str]) -> dict[str, Any]:
    checked = read_dag_node(call, node)
    if checked["status"] == "mismatch":
        raise DeploymentError(f"{node['role']}: runtime codehash mismatch at {node['address']}")
    return checked


def _cast_args(chain_id: int, calldata: str) -> list[str]:
    return ["cast", "send", NICK, "--data", calldata, "--chain", str(chain_id), "--json", "--color", "never"]


def _cast_command(chain_id: int, calldata: str, signer: list[str]) -> str:
    suffix = shlex.join(signer) if signer else '--account "${GLAUX_KEYSTORE:?Set GLAUX_KEYSTORE}"'
    return f"{shlex.join(_cast_args(chain_id, calldata))} {suffix}"


def _plan(
    call: Callable[[str, list[Any]], Any], chain_id: int, nodes: list[dict[str, str]], signer: list[str]
) -> list[dict[str, Any]]:
    plan = []
    for node in nodes:
        checked = _read_node(call, node)
        if checked["status"] == "missing":
            calldata = node["calldata"]
            checked["transaction"] = {"to": NICK, "data": calldata, "value": "0x0"}
            checked["cast_send"] = _cast_command(chain_id, calldata, signer)
        plan.append(checked)
    return plan


def _send(
    chain_id: int, node: dict[str, str], rpc: str, signer: list[str], progress: list[dict[str, str]]
) -> None:
    role = node["role"]
    # Pass only the environment Cast needs. A standalone project root avoids Foundry's dotenv discovery.
    env = {key: os.environ[key] for key in ("PATH", "HOME", "TERM", "LANG") if key in os.environ}
    env.update(ETH_RPC_URL=rpc, FOUNDRY_CONFIG=os.devnull)
    with TemporaryDirectory(prefix="glaux-cast-") as cwd:
        (Path(cwd) / ".git").mkdir()
        try:
            result = subprocess.run(
                _cast_args(chain_id, node["calldata"]) + signer,
                cwd=cwd,
                env=env,
                stdout=subprocess.PIPE,
                stderr=subprocess.DEVNULL,
                check=False,
            )
        except FileNotFoundError:
            raise DeploymentError("cast executable was not found") from None
    try:
        receipt = loads(result.stdout.decode("utf-8"))
    except (ValueError, RecursionError):
        receipt = None
    tx_hash = receipt.get("transactionHash") if isinstance(receipt, dict) else None
    if _is_hash(tx_hash):
        entry = {"node": role, "address": node["address"], "tx_hash": tx_hash.lower()}
        progress.append(entry)
        print(f"deploy_dag: broadcast {json.dumps({'chain_id': chain_id, **entry})}", file=sys.stderr, flush=True)
    if result.returncode:
        raise DeploymentError(f"{role}: cast send exited with code {result.returncode}")
    if not isinstance(receipt, dict):
        raise DeploymentError(f"{role}: cast send returned an invalid receipt")
    if not _is_hash(tx_hash):
        raise DeploymentError(f"{role}: cast send returned an invalid transaction hash")
    if receipt.get("status") != "0x1":
        raise DeploymentError(f"{role}: cast send receipt did not confirm success")


def _broadcast(
    call: Callable[[str, list[Any]], Any],
    metadata: dict[str, Any],
    nodes: list[dict[str, str]],
    planned: list[dict[str, Any]],
    rpc: str,
    signer: list[str],
    progress: list[dict[str, str]],
) -> dict[str, Any]:
    for node, entry in zip(nodes, planned, strict=True):
        if entry["status"] == "deployed" or _read_node(call, node)["status"] == "deployed":
            continue
        _send(metadata["chain_id"], node, rpc, signer, progress)
        for attempt in range(POST_RECEIPT_CODE_ATTEMPTS):
            if attempt:
                sleep(POST_RECEIPT_CODE_RETRY_DELAY)
            if _read_node(call, node)["status"] == "deployed":
                break
        else:
            raise DeploymentError(f"{node['role']}: runtime code is missing after the receipt")
    return metadata | {
        "addresses": {node["role"]: node["address"] for node in nodes},
        "tx_hashes": {entry["node"]: entry["tx_hash"] for entry in progress},
        "verified_codehashes": {node["role"]: node["runtime_codehash"] for node in nodes},
    }


def _cast_script(plan: list[dict[str, Any]], allow_insecure_rpc: bool) -> str:
    lines = [entry["cast_send"] for entry in plan if entry["status"] == "missing"]
    if not lines:
        return "#!/bin/sh\n# All six DAG nodes are deployed.\n"
    script = f'''#!/bin/sh
set -eu
# Run from the repository root with GLAUX_RPC_URL set to the target endpoint.
python3 -c 'import os
from scripts.tools.rpc_url import validate_rpc_url
validate_rpc_url(os.environ.get("GLAUX_RPC_URL", ""), allow_insecure_http={allow_insecure_rpc})'
cast_dir=$(mktemp -d)
trap 'cd / && rmdir "$cast_dir/.git" "$cast_dir"' EXIT
mkdir "$cast_dir/.git"
cd "$cast_dir"
cast() {{
    env -i PATH="$PATH" HOME="$HOME" TERM="${{TERM:-dumb}}" FOUNDRY_CONFIG=/dev/null \\
        ETH_RPC_URL="$GLAUX_RPC_URL" cast "$@" 2>/dev/null
}}
'''
    # Cast output is omitted here as the deployment CLI checks receipts and runtimes itself.
    return script + "\n".join(f"{line} >/dev/null" for line in lines) + "\n"


def _check_output_path(path: Path, forbidden: tuple[Path, ...], label: str) -> None:
    if path.is_symlink():
        raise ValueError(f"{label} must not be a symlink: {path}")
    if path.exists() and not path.is_file():
        raise ValueError(f"{label} must be a regular file: {path}")
    resolved = path.resolve()
    for other in forbidden:
        if resolved == other.resolve() or (path.exists() and other.exists() and path.samefile(other)):
            raise ValueError(f"{label} must be distinct from {other}")


def _write_text_atomic(text: str, path: Path) -> None:
    if path.is_symlink():
        raise ValueError(f"output path must not be a symlink: {path}")
    with NamedTemporaryFile(mode="w", encoding="utf-8", dir=path.parent, delete=False) as output:
        temp = Path(output.name)
        try:
            output.write(text)
            output.close()
            temp.replace(path)
        finally:
            temp.unlink(missing_ok=True)


def _write_json(data: dict[str, Any], path: Path | None, *, script_stdout: bool = False) -> None:
    text = json.dumps(data, indent=2, sort_keys=True) + "\n"
    if path is None:
        (sys.stderr if script_stdout else sys.stdout).write(text)
        return
    _write_text_atomic(text, path)


def _script_target(value: str) -> str:
    """Accept `-` or a local path, kept as a string so that `-` stays distinct from the file `./-`."""
    _local_path(value)
    return value


def main(argv: list[str] | None = None, rpc_call: RpcCall = http_rpc_call) -> int:
    """Run the planner, executor or offline record validator."""
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--manifest", required=True, type=_local_path, help="CREATE2 DAG manifest")
    parser.add_argument("--rpc", metavar="URL", help="RPC endpoint for on-chain checks")
    parser.add_argument("--chain-id", metavar="INT", help="expected chain ID (required with --broadcast)")
    parser.add_argument("--allow-insecure-rpc", action="store_true", help="allow a plain http:// endpoint")
    modes = parser.add_mutually_exclusive_group()
    modes.add_argument("--dry-run", action="store_true", help="plan deployments without sending (default)")
    modes.add_argument("--broadcast", action="store_true", help="sign and send missing NICK transactions")
    modes.add_argument("--validate-record", type=_local_path, metavar="FILE", help="validate a chain record offline")
    signers = parser.add_mutually_exclusive_group()
    signers.add_argument("--account", metavar="NAME", help="Foundry keystore account name")
    signers.add_argument("--ledger", action="store_true", help="sign with a Ledger")
    signers.add_argument("--trezor", action="store_true", help="sign with a Trezor")
    parser.add_argument(
        "--cast-script", type=_script_target, metavar="FILE", help="write dry-run commands to FILE or '-' for stdout"
    )
    parser.add_argument("--record-out", type=_local_path, metavar="FILE", help="write the broadcast record to FILE")
    args, unknown = parser.parse_known_args(argv)
    if unknown:
        parser.error("unrecognized arguments")
    try:
        expected_chain_id = None if args.chain_id is None else int(args.chain_id)
    except ValueError:
        parser.error("--chain-id must be a positive integer")
    if expected_chain_id is not None and expected_chain_id <= 0:
        parser.error("--chain-id must be a positive integer")
    if args.broadcast and expected_chain_id is None:
        parser.error("--broadcast requires --chain-id")
    if args.account is not None and (not ACCOUNT_NAME.fullmatch(args.account) or RAW_KEY.fullmatch(args.account)):
        parser.error("--account requires a Foundry keystore name")
    signer = []
    if args.account is not None:
        signer = ["--account", args.account]
    elif args.ledger or args.trezor:
        signer = ["--ledger" if args.ledger else "--trezor"]
    if args.broadcast and not signer:
        parser.error("--broadcast requires --account, --ledger or --trezor")
    if args.validate_record is None and args.rpc is None:
        parser.error("--rpc is required for planning or broadcasting")
    if args.validate_record is not None and (args.rpc is not None or args.allow_insecure_rpc or signer):
        parser.error("--validate-record cannot be combined with --rpc, --allow-insecure-rpc or a signer")
    if args.cast_script is not None and (args.broadcast or args.validate_record is not None):
        parser.error("--cast-script is available in dry-run mode")
    if args.record_out is not None and not args.broadcast:
        parser.error("--record-out requires --broadcast")

    rpc = args.rpc or ""
    try:
        manifest = loads(args.manifest.read_text(encoding="utf-8"))
        if args.validate_record is not None:
            validate_record(
                loads(args.validate_record.read_text(encoding="utf-8")),
                manifest,
                expected_chain_id=expected_chain_id,
            )
            print("Chain record matches the manifest.")
            return 0
        validate_rpc_url(rpc, allow_insecure_http=args.allow_insecure_rpc)
        nodes = _deployment_nodes(manifest)
        if args.record_out is not None:
            _check_output_path(args.record_out, (args.manifest,), "--record-out")
        if args.cast_script is not None and args.cast_script != "-":
            _check_output_path(Path(args.cast_script), (args.manifest,), "--cast-script")
    except (OSError, ValueError, RecursionError) as exc:
        print(f"deploy_dag: {redact(str(exc), rpc)}", file=sys.stderr)
        return 2

    def call(method: str, params: list[Any]) -> Any:
        return rpc_call(rpc, method, params)

    progress: list[dict[str, str]] = []
    try:
        chain_id = read_chain_id(call)
        if expected_chain_id is not None and chain_id != expected_chain_id:
            raise DeploymentError(f"expected chain ID {expected_chain_id}, found {chain_id}")
        if args.broadcast and not manifest.get("canonical", False) and chain_id in KNOWN_MAINNET_CHAIN_IDS:
            raise DeploymentError(f"refusing to broadcast a non-canonical manifest on mainnet chain ID {chain_id}")
        if not _check_code(call, NICK, NICK_RUNTIME_BYTES, NICK_RUNTIME_KECCAK)[0]:
            raise DeploymentError("NICK factory is missing or has an unexpected runtime codehash")
        metadata = {
            "chain_id": chain_id,
            "manifest_schema": manifest["schema"],
            "canonical": manifest.get("canonical", False),
        }
        planned = _plan(call, chain_id, nodes, signer)
        if args.broadcast:
            if args.record_out is not None:
                args.record_out.parent.mkdir(parents=True, exist_ok=True)
            record = _broadcast(call, metadata, nodes, planned, rpc, signer, progress)
            _write_json(record, args.record_out)
        else:
            _write_json(metadata | {"nodes": planned}, None, script_stdout=args.cast_script == "-")
            if args.cast_script is not None:
                script = _cast_script(planned, args.allow_insecure_rpc)
                if args.cast_script == "-":
                    sys.stdout.write(script)
                else:
                    script_path = Path(args.cast_script)
                    _check_output_path(script_path, (args.manifest,), "--cast-script")
                    _write_text_atomic(script, script_path)
    except (DeploymentError, OSError, RpcError, ValueError) as exc:
        print(f"deploy_dag: {redact(str(exc), rpc)}", file=sys.stderr)
        if progress:
            recovery = {"chain_id": expected_chain_id, "transactions": progress}
            print(f"deploy_dag: recovery {json.dumps(recovery)}", file=sys.stderr, flush=True)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
