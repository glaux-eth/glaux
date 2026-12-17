"""Probe ERC-4337 v0.7 bundlers and an ERC-6492 validator with read-only RPC calls.

Run with `python -m scripts.testnet.probe_bundler_erc6492`. Supply a
`--bundler NAME=URL` for each bundler and optionally `--user-op FILE` with
a v0.7 JSON-RPC UserOperation object. The operation is sent unchanged for
gas estimation. Supply `--rpc URL --erc6492-fixture FILE` to check a signature.

The fixture is a JSON object with `signer` (address), `digest` (bytes32)
and `signature` (bytes). With `--validator-address`, the probe ABI-encodes
`isValidSig(address,bytes32,bytes)`. For a deployless call, supply
`deployless_calldata` in the fixture, consisting of verifier initcode
followed by ABI-encoded constructor arguments (signer, digest, signature).

The two modes return the verdict in different formats and each accepts only
its own. A deployed validator returns a 32-byte ABI bool. The deployless
initcode returns a single byte, `0x01` or `0x00`, as the ERC-6492 reference
`ValidateSigOffchain` constructor does.

JSON goes to stdout by default. Exit status is 0 when all probes pass, 1
for a failed probe or rejected signature, and 2 for a CLI or file error.
"""

import argparse
import html
import http.client
import json
import math
import re
import sys
from collections.abc import Callable
from functools import partial
from pathlib import Path
from time import perf_counter
from typing import Any

from eth_abi import encode
from eth_utils import keccak

from scripts.bundler.probe_bundler import Transport, TransportError, http_transport
from scripts.testnet.qualify_network import RpcError, read_chain_id
from scripts.tools.rpc_url import redact_and_truncate, validate_rpc_url

SCHEMA = "bundler-erc6492-probe/1"
ENTRYPOINT_V07 = "0x0000000071727de22e5e9d8baf0edac6f37da032"
ERC6492_MAGIC_SUFFIX = "6492649264926492649264926492649264926492649264926492649264926492"
_VALIDATOR_TYPES = ("address", "bytes32", "bytes")
UNIVERSAL_SIG_VALIDATOR_IS_VALID_SIG_SELECTOR = "0x" + keccak(text="isValidSig(address,bytes32,bytes)")[:4].hex()

DEFAULT_TIMEOUT = 20.0
MESSAGE_LIMIT = 300
_METHODS = frozenset({"eth_chainId", "eth_supportedEntryPoints", "eth_estimateUserOperationGas", "eth_call"})
_GAS_REQUIRED = ("preVerificationGas", "verificationGasLimit", "callGasLimit")
_GAS_OPTIONAL = ("paymasterVerificationGasLimit", "paymasterPostOpGasLimit")
_QUANTITY = re.compile(r"0x[0-9a-fA-F]+")
_DATA = re.compile(r"0x(?:[0-9a-fA-F]{2})+")
_MAX_UINT256 = 2**256 - 1
# The rejecting result, the accepting result and the name of the format, per mode. A deployed validator returns
# an ABI bool; the ERC-6492 deployless constructor returns one raw byte.
_VERDICTS = {
    "deployed": ("0x" + "00" * 32, "0x" + "00" * 31 + "01", "a canonical 32-byte ABI boolean"),
    "deployless": ("0x00", "0x01", "a single 0x00 or 0x01 byte"),
}
RpcResult = Callable[[str, list[Any]], Any]


def _rpc_result(transport: Transport, method: str, params: list[Any]) -> Any:
    if method not in _METHODS:
        raise RpcError("RPC method is outside the read-only probe")
    try:
        reply = transport(method, params)
    except (
        TransportError,
        OSError,
        ValueError,
        TypeError,
        OverflowError,
        RecursionError,
        http.client.HTTPException,
    ) as exc:
        raise RpcError(f"{method}: transport failure: {exc}") from None
    if isinstance(reply, dict):
        error = reply.get("error")
        if isinstance(error, dict) and isinstance(error.get("message"), str):
            code = error.get("code")
            label = f"JSON-RPC error {code}" if type(code) is int else "JSON-RPC error"
            raise RpcError(f"{method}: {label}: {error['message']}")
        if (
            "error" not in reply
            and reply.get("jsonrpc") == "2.0"
            and type(reply.get("id")) is int
            and reply["id"] == 1
            and "result" in reply
        ):
            return reply["result"]
    raise RpcError(f"{method}: malformed JSON-RPC response")


def _endpoint(url: str, rpc_call: Transport | None, timeout: float, allow_insecure_http: bool) -> RpcResult:
    validate_rpc_url(url, allow_insecure_http=allow_insecure_http)
    if not math.isfinite(timeout) or timeout <= 0:
        raise ValueError("timeout must be a positive finite number")
    transport = (
        rpc_call
        if rpc_call is not None
        else http_transport(url, timeout=timeout, allow_insecure_rpc=allow_insecure_http)
    )
    return partial(_rpc_result, transport)


def _check_chain(call: RpcResult, report: dict[str, Any], chain_id: int | None) -> None:
    found = read_chain_id(call)
    if found > _MAX_UINT256:
        raise ValueError("chain ID exceeds uint256")
    report["chain_id"] = found
    if chain_id is not None and found != chain_id:
        raise ValueError(f"chain ID mismatch: expected {chain_id}, found {found}")


def _timed_result(call: RpcResult, method: str, params: list[Any], report: dict[str, Any]) -> Any:
    start = perf_counter()
    try:
        return call(method, params)
    finally:
        report["latency_ms"] = round((perf_counter() - start) * 1_000, 3)


def _gas_estimates(reply: Any) -> dict[str, int]:
    if not isinstance(reply, dict):
        raise ValueError("gas estimate must be an object")
    estimates = {}
    for field in (*_GAS_REQUIRED, *_GAS_OPTIONAL):
        required = field in _GAS_REQUIRED
        if not required and field not in reply:
            continue
        value = reply.get(field)
        if isinstance(value, str) and _QUANTITY.fullmatch(value):
            value = int(value, 16)
        # EntryPoint v0.7 packs every gas limit as uint128; only preVerificationGas is a uint256.
        bits = 256 if field == "preVerificationGas" else 128
        if type(value) is not int or not int(required) <= value < 2**bits:
            requirement = "a positive" if required else "a non-negative"
            raise ValueError(f"gas estimate {field} must be {requirement} uint{bits} hex quantity or integer")
        estimates[field] = value
    return estimates


def probe_bundler(
    url: str,
    *,
    chain_id: int | None = None,
    user_op: dict[str, Any] | None = None,
    timeout: float = DEFAULT_TIMEOUT,
    allow_insecure_http: bool = False,
    rpc_call: Transport | None = None,
    redact_urls: tuple[str, ...] = (),
) -> dict[str, Any]:
    """Check the bundler chain, EntryPoint and optional UserOperation estimate."""
    report: dict[str, Any] = {
        "ok": False,
        "chain_id": None,
        "entrypoint": None,
        "gas_estimate": None,
        "latency_ms": None,
        "error": None,
    }
    try:
        if user_op is not None and not isinstance(user_op, dict):
            raise ValueError("UserOperation must be an object")
        call = _endpoint(url, rpc_call, timeout, allow_insecure_http)
        _check_chain(call, report, chain_id)
        entries = call("eth_supportedEntryPoints", [])
        if not isinstance(entries, list):
            raise ValueError("eth_supportedEntryPoints must return a list")
        if not any(isinstance(entry, str) and entry.lower() == ENTRYPOINT_V07 for entry in entries):
            raise ValueError("EntryPoint v0.7 is missing from eth_supportedEntryPoints")
        report["entrypoint"] = ENTRYPOINT_V07
        if user_op is not None:
            params = [user_op, ENTRYPOINT_V07]
            report["gas_estimate"] = _gas_estimates(_timed_result(call, "eth_estimateUserOperationGas", params, report))
        report["ok"] = True
    except (RpcError, ValueError) as exc:
        report["error"] = redact_and_truncate(str(exc), MESSAGE_LIMIT, url, *redact_urls)
    return report


def _hex_bytes(value: Any, field: str, size: int | None = None) -> bytes:
    if not isinstance(value, str) or not _DATA.fullmatch(value):
        raise ValueError(f"{field} must be non-empty 0x-prefixed hex bytes")
    if size is not None and len(value) != 2 + size * 2:
        raise ValueError(f"{field} must be {size} bytes")
    return bytes.fromhex(value[2:])


def _validator_call(fixture: dict[str, Any], validator_address: str | None, signature: bytes) -> dict[str, str]:
    signer = _hex_bytes(fixture.get("signer"), "signer", 20)
    digest = _hex_bytes(fixture.get("digest"), "digest", 32)
    args = encode(_VALIDATOR_TYPES, (signer, digest, signature))
    if validator_address is not None:
        address = "0x" + _hex_bytes(validator_address, "validator address", 20).hex()
        return {"to": address, "data": UNIVERSAL_SIG_VALIDATOR_IS_VALID_SIG_SELECTOR + args.hex()}
    calldata = _hex_bytes(fixture.get("deployless_calldata"), "deployless_calldata")
    if len(calldata) <= len(args) or not calldata.endswith(args):
        raise ValueError("deployless_calldata must contain initcode followed by the ABI-encoded fixture arguments")
    return {"data": "0x" + calldata.hex()}


def probe_erc6492(
    url: str,
    fixture: dict[str, Any],
    *,
    validator_address: str | None = None,
    allow_deployed_sig: bool = False,
    chain_id: int | None = None,
    timeout: float = DEFAULT_TIMEOUT,
    allow_insecure_http: bool = False,
    rpc_call: Transport | None = None,
    redact_urls: tuple[str, ...] = (),
) -> dict[str, Any]:
    """Return the verifier's boolean verdict or an error when the call cannot be evaluated."""
    report: dict[str, Any] = {
        "ok": False,
        "chain_id": None,
        "mode": "deployless" if validator_address is None else "deployed",
        "validator_address": None,
        "is_erc6492_wrapped": False,
        "valid": None,
        "latency_ms": None,
        "error": None,
    }
    try:
        if not isinstance(fixture, dict):
            raise ValueError("ERC-6492 fixture must be an object")
        signature = _hex_bytes(fixture.get("signature"), "signature")
        wrapped = signature.hex().endswith(ERC6492_MAGIC_SUFFIX)
        report["is_erc6492_wrapped"] = wrapped
        if not wrapped and not allow_deployed_sig:
            raise ValueError("signature is missing the ERC-6492 magic suffix; use --allow-deployed-sig to allow it")
        transaction = _validator_call(fixture, validator_address, signature)
        if "to" in transaction:
            report["validator_address"] = redact_and_truncate(transaction["to"], MESSAGE_LIMIT, url, *redact_urls)
        call = _endpoint(url, rpc_call, timeout, allow_insecure_http)
        if chain_id is not None:
            _check_chain(call, report, chain_id)
        result = _timed_result(call, "eth_call", [transaction, "latest"], report)
        rejected, accepted, expected = _VERDICTS[report["mode"]]
        if not isinstance(result, str) or result not in (rejected, accepted):
            raise ValueError(f"eth_call must return {expected}")
        report["valid"] = report["ok"] = result == accepted
    except (RpcError, ValueError) as exc:
        report["error"] = redact_and_truncate(str(exc), MESSAGE_LIMIT, url, *redact_urls)
    return report


def _markdown_cell(value: Any) -> str:
    if value is None:
        return "—"
    if isinstance(value, bool):
        return "true" if value else "false"
    text = " ".join(str(value).splitlines())
    # Brackets are escaped too: a remote error message must not render as a link or as an image that is fetched.
    escapes = {"|": "&#124;", "`": "&#96;", "\\": "&#92;", "[": "&#91;", "]": "&#93;"}
    return html.escape(text, quote=False).translate(str.maketrans(escapes))


def markdown_report(report: dict[str, Any]) -> str:
    """Render the redacted report as a Markdown table."""
    lines = [
        "| Probe | Target | Chain ID | Status | Latency (ms) | ERC-6492 wrapped "
        "| Signature valid | Gas estimate | Error |",
        "| --- | --- | --- | --- | --- | --- | --- | --- | --- |",
    ]
    rows = [("Bundler", item["name"], item) for item in report["bundlers"]]
    verifier = report["erc6492"]
    if verifier is not None:
        rows.append(("ERC-6492", verifier["validator_address"] or verifier["mode"], verifier))
    for probe, target, item in rows:
        gas = item.get("gas_estimate") or {}
        cells = (
            probe,
            target,
            item["chain_id"],
            "PASS" if item["ok"] else "FAIL",
            item["latency_ms"],
            item.get("is_erc6492_wrapped"),
            item.get("valid"),
            ", ".join(f"{key}={value}" for key, value in gas.items()) or None,
            item["error"],
        )
        lines.append("| " + " | ".join(_markdown_cell(value) for value in cells) + " |")
    return "\n".join(lines) + "\n"


def _read_object(path: Path, label: str) -> dict[str, Any]:
    try:
        with path.open(encoding="utf-8") as file:
            value = json.load(file)
    except (OSError, ValueError, RecursionError):
        raise ValueError(f"could not read {label} as JSON") from None
    if not isinstance(value, dict):
        raise ValueError(f"{label} must be a JSON object")
    return value


def main(argv: list[str] | None = None) -> int:
    """Run the command line and return the exit code."""
    parser = argparse.ArgumentParser(
        description="Probe ERC-4337 v0.7 bundlers and an ERC-6492 validator.",
        allow_abbrev=False,
        exit_on_error=False,
    )
    parser.add_argument(
        "--bundler", action="append", default=[], metavar="NAME=URL", help="repeatable bundler endpoint"
    )
    parser.add_argument("--rpc", metavar="URL", help="RPC endpoint for the ERC-6492 fixture")
    parser.add_argument("--chain-id", metavar="INT", help="expected chain ID in decimal or 0x hex")
    parser.add_argument("--user-op", type=Path, metavar="FILE", help="v0.7 UserOperation JSON object for estimation")
    parser.add_argument("--erc6492-fixture", type=Path, metavar="FILE", help="ERC-6492 fixture JSON object")
    parser.add_argument("--validator-address", metavar="ADDRESS", help="deployed isValidSig validator")
    parser.add_argument(
        "--allow-deployed-sig", action="store_true", help="accept signatures without the ERC-6492 suffix"
    )
    parser.add_argument("--allow-insecure-rpc", action="store_true", help="allow plain HTTP endpoints")
    parser.add_argument("--json-out", type=Path, metavar="FILE", help="write JSON here instead of stdout")
    parser.add_argument("--md-out", type=Path, metavar="FILE", help="write a Markdown report")
    parser.add_argument(
        "--timeout", metavar="SECONDS", default=DEFAULT_TIMEOUT, help="timeout per request (default: 20)"
    )
    try:
        args, unknown = parser.parse_known_args(argv)
    except argparse.ArgumentError:
        parser.error(redact_and_truncate("invalid argument or missing value", MESSAGE_LIMIT))

    urls = tuple(item.partition("=")[2] for item in args.bundler)
    if args.rpc is not None:
        urls += (args.rpc,)
    try:
        if unknown:
            raise ValueError("unrecognized arguments")
        if not args.bundler and args.rpc is None:
            raise ValueError("specify --bundler or --rpc with --erc6492-fixture")
        if (args.rpc is None) != (args.erc6492_fixture is None):
            raise ValueError("--rpc and --erc6492-fixture must be supplied together")
        if args.rpc is None and (args.validator_address is not None or args.allow_deployed_sig):
            raise ValueError("validator options require --erc6492-fixture")
        if args.user_op is not None and not args.bundler:
            raise ValueError("--user-op requires a bundler")
        if args.json_out is not None and args.json_out == args.md_out:
            raise ValueError("--json-out and --md-out require separate files")
        try:
            timeout = float(args.timeout)
        except ValueError:
            timeout = 0.0
        if not math.isfinite(timeout) or timeout <= 0:
            raise ValueError("--timeout must be a positive finite number")
        chain_id = None
        if args.chain_id is not None:
            if _QUANTITY.fullmatch(args.chain_id):
                chain_id = int(args.chain_id, 16)
            elif re.fullmatch(r"[0-9]+", args.chain_id):
                try:
                    chain_id = int(args.chain_id, 10)
                except ValueError:
                    pass
            if not chain_id or chain_id > _MAX_UINT256:
                raise ValueError("--chain-id must be a positive uint256 integer")
        bundlers = {}
        for item in args.bundler:
            name, separator, url = item.partition("=")
            if not separator or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]*", name) or name in bundlers:
                raise ValueError("--bundler takes NAME=URL with a unique label")
            bundlers[name] = url
        user_op = None if args.user_op is None else _read_object(args.user_op, "UserOperation")
        fixture = None if args.erc6492_fixture is None else _read_object(args.erc6492_fixture, "ERC-6492 fixture")
    except ValueError as exc:
        print(redact_and_truncate(str(exc), MESSAGE_LIMIT, *urls), file=sys.stderr)
        return 2

    options = dict(chain_id=chain_id, timeout=timeout, allow_insecure_http=args.allow_insecure_rpc, redact_urls=urls)
    results = [
        {"name": redact_and_truncate(name, MESSAGE_LIMIT, *urls), **probe_bundler(url, user_op=user_op, **options)}
        for name, url in bundlers.items()
    ]
    verifier = (
        None
        if fixture is None
        else probe_erc6492(
            args.rpc,
            fixture,
            validator_address=args.validator_address,
            allow_deployed_sig=args.allow_deployed_sig,
            **options,
        )
    )
    ok = all(item["ok"] for item in results) and (verifier is None or verifier["ok"])
    report = {"schema": SCHEMA, "ok": ok, "bundlers": results, "erc6492": verifier}
    try:
        json_text = json.dumps(report, indent=2, sort_keys=True) + "\n"
        if args.json_out is None:
            sys.stdout.write(json_text)
        else:
            args.json_out.write_text(json_text, encoding="utf-8")
        if args.md_out is not None:
            args.md_out.write_text(markdown_report(report), encoding="utf-8")
    except (OSError, ValueError) as exc:
        message = redact_and_truncate(f"could not write report ({type(exc).__name__})", MESSAGE_LIMIT, *urls)
        print(message, file=sys.stderr)
        return 2
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
