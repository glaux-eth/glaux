"""Live, read-only companion of `hegota_devnet1_prep` for the Day-0 migration on `hegota-devnet-1`.

The runner sends JSON-RPC requests from `READ_ONLY_METHODS` only. It never signs or broadcasts a transaction and never
takes a private key or a reserve seed: the operator signs and submits the transactions separately.

Subcommands:

- `probe-live`: qualify an endpoint. The chain ID, the client version, the head block, the runtime code hashes of the
  Nick CREATE2 factory and of `GlauxSlhVerifier`, optionally the `Glaux7851Shell` runtime for a logic contract and an
  anchor, and a `debug_traceCall` of a constant-returning code set through `stateOverrides`, as the preflight needs.
- `run-preflight`: send the `debug_traceCall` request that `hegota_devnet1_prep build` wrote, save the reply and judge
  it with `hegota_devnet1_prep.check_trace`. The request must equal the one in the verified bundle, and the endpoint
  must serve the chain of the bundle.
- `capture-proof`: after the migration and the relayed `pqSpend`, check both transactions against the bundle, the
  account code (`0xef0101 || anchor`) and the empty `ecRecover` reply for the old key (EIP-8151). An empty reply proves
  nothing unless the signature is valid and the precompile answers, so the signature must recover to the account
  offline, and the same signature with the other parity, which recovers to an unrelated address, must still be
  answered. `receipts.json` and `SUMMARY.md` are written only when every check passes.

A GO or a PASS is only as good as the endpoint: use one you trust. No output contains the RPC URL. Text received from
the node is scrubbed of the URL and of its parts (`scripts.tools.rpc_url.redact`). A saved trace is byte-for-byte the
reply of the node, unless the reply echoes a part of the URL: the scrubbed reply is then saved and judged instead.

Usage::

    python -m scripts.testnet.hegota_devnet1_runner probe-live --rpc-url URL [--chain-id 705537178] \\
        [--logic ADDR --anchor ADDR --shell ADDR] [--out FILE]
    python -m scripts.testnet.hegota_devnet1_runner run-preflight --rpc-url URL --bundle FILE \\
        --preflight-json FILE --trace-out FILE [--out FILE] [--overwrite]
    python -m scripts.testnet.hegota_devnet1_runner capture-proof --rpc-url URL --bundle FILE \\
        --migrate-tx HASH --spend-tx HASH --ecrecover-hash HEX32 --ecrecover-sig HEX65 --out-dir DIR

The URL must be `https://`; plain `http://` (a local node, say) needs `--allow-insecure-rpc`.

Exit codes: 0 GO or PASS, 1 a check failed (NO-GO), 2 invalid input or an output that cannot be written.
"""

from __future__ import annotations

import argparse
import hashlib
import http.client
import json
import os
import re
import sys
import tempfile
import urllib.error
import urllib.request
from collections.abc import Callable, Iterable, Sequence
from pathlib import Path
from typing import Any, Final, NamedTuple

if not __package__:
    # Run as a file: make the repository root importable.
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from scripts.testnet import hegota_devnet1_prep as prep  # noqa: E402
from scripts.testnet.qualify_network import NICK, NICK_RUNTIME_KECCAK, RpcError  # noqa: E402
from scripts.tools import strict_json  # noqa: E402
from scripts.tools.rpc_url import PLACEHOLDER, redact, redact_and_truncate, validate_rpc_url  # noqa: E402
from scripts.tools.verify_address import K1, keccak256  # noqa: E402

REPORT_SCHEMA: Final = "glaux.hegota-devnet1.runner/1"
PROOF_SCHEMA: Final = "glaux.hegota-devnet1.day0-proof/1"
RECEIPTS_NAME: Final = "receipts.json"
SUMMARY_NAME: Final = "SUMMARY.md"

#: The only JSON-RPC methods the runner sends. None of them changes the state of the chain or of the node.
READ_ONLY_METHODS: Final = frozenset(
    {
        "debug_traceCall",
        "eth_blockNumber",
        "eth_call",
        "eth_chainId",
        "eth_getCode",
        "eth_getTransactionByHash",
        "eth_getTransactionReceipt",
        "web3_clientVersion",
    }
)
TIMEOUT_SECONDS: Final = 60.0
#: The call trace of a migration lists every SHA-256 precompile call of the SLH-DSA verifications: several megabytes.
MAX_REPLY_BYTES: Final = 64 * 1024 * 1024
MESSAGE_LIMIT: Final = 300

#: Target of the `debug_traceCall` probe, derived from a fixed label. The code exists only in the state override:
#: PUSH1 42, PUSH0, MSTORE, PUSH1 32, PUSH0, RETURN.
TRACE_PROBE_ACCOUNT: Final = "0x" + keccak256(b"hegota-devnet1-runner/trace-probe")[12:].hex()
TRACE_PROBE_CODE: Final = "0x602a5f5260205ff3"
TRACE_PROBE_OUTPUT: Final = "0x" + (42).to_bytes(32, "big").hex()

_QUANTITY = re.compile(r"0x(?:0|[1-9a-fA-F][0-9a-fA-F]*)")
_DATA = re.compile(r"0x(?:[0-9a-fA-F]{2})*")
_HASH = re.compile(r"0x[0-9a-fA-F]{64}")

#: `(url, request body) -> reply body`, raising `RpcError` on any failure.
Transport = Callable[[str, bytes], bytes]
#: The outcome of one check and the facts behind it.
Check = tuple[bool, dict[str, Any]]


class UsageError(ValueError):
    """An argument, an input file or an output path is invalid (exit code 2)."""


class CheckError(Exception):
    """A value read from the chain failed a check (exit code 1)."""


def _expect(condition: bool, message: str) -> None:
    if not condition:
        raise CheckError(message)


# ---------------------------------------------------------------------------
# JSON-RPC.
# ---------------------------------------------------------------------------


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """Follow no redirect: the 30x reply then surfaces as an `HTTPError`."""

    def redirect_request(self, *_args: Any, **_kwargs: Any) -> None:
        return None


_OPENER = urllib.request.build_opener(_NoRedirect)


def _is_error_reply(raw: bytes) -> bool:
    try:
        reply = strict_json.loads(raw.decode("utf-8"))
    except (ValueError, RecursionError):
        return False
    return isinstance(reply, dict) and isinstance(reply.get("error"), dict)


def http_transport(url: str, body: bytes) -> bytes:
    """Post one request and return the reply body. No error message contains the URL."""
    headers = {"Content-Type": "application/json", "User-Agent": "json-rpc-client/1"}
    status = None
    try:
        request = urllib.request.Request(url, data=body, headers=headers)
        try:
            with _OPENER.open(request, timeout=TIMEOUT_SECONDS) as reply:
                raw = reply.read(MAX_REPLY_BYTES + 1)
        except urllib.error.HTTPError as exc:
            try:
                status, raw = exc.code, exc.read(MAX_REPLY_BYTES + 1)
            finally:
                exc.close()
    except (OSError, ValueError, http.client.HTTPException) as exc:
        raise RpcError(f"transport failure ({type(exc).__name__})") from None
    if len(raw) > MAX_REPLY_BYTES:
        raise RpcError(f"the reply exceeds {MAX_REPLY_BYTES} bytes")
    if status is not None:
        if 300 <= status < 400:
            raise RpcError("redirect rejected")
        # Some nodes send the JSON-RPC error object with a 4xx or 5xx status.
        if not _is_error_reply(raw):
            raise RpcError(f"HTTP status {status}")
    return raw


class RpcClient:
    """Send read-only requests to one endpoint."""

    def __init__(self, url: str, transport: Transport) -> None:
        self._url, self._transport = url, transport

    def clean(self, text: str) -> str:
        """Scrub text from the node of the endpoint, bound its length and keep printable ASCII only."""
        return re.sub(r"[^ -~]", "?", redact_and_truncate(text, MESSAGE_LIMIT, self._url))

    def scrub(self, value: Any) -> Any:
        """Redact the echoes of the endpoint in every string of a decoded JSON value."""
        if isinstance(value, str):
            return redact(value, self._url)
        if isinstance(value, list):
            return [self.scrub(item) for item in value]
        if isinstance(value, dict):
            return {self.scrub(key): self.scrub(item) for key, item in value.items()}
        return value

    def post(self, request: dict[str, Any]) -> tuple[bytes, dict[str, Any]]:
        """Send `request`; return the raw reply and its envelope, which holds a result or an error object."""
        method = request["method"]
        if method not in READ_ONLY_METHODS:
            raise RpcError("refused to send a method outside the read-only allowlist")
        try:
            raw = self._transport(self._url, json.dumps(request).encode("utf-8"))
        except RpcError as exc:
            raise RpcError(self.clean(f"{method}: {exc}")) from None
        except (OSError, ValueError, http.client.HTTPException) as exc:
            raise RpcError(f"{method}: transport failure ({type(exc).__name__})") from None
        try:
            reply = strict_json.loads(raw.decode("utf-8"))
        except (ValueError, RecursionError):
            raise RpcError(f"{method}: the reply is not strict JSON") from None
        if not isinstance(reply, dict) or reply.get("jsonrpc") != "2.0":
            raise RpcError(f"{method}: malformed JSON-RPC reply")
        failed, found = reply.get("error") is not None, reply.get("id")
        # The ID of an error reply is null when the node could not read the request.
        known = type(found) is int and found == request["id"]
        if not (known or (failed and found is None)) or not (failed or "result" in reply):
            raise RpcError(f"{method}: malformed JSON-RPC reply")
        return raw, reply

    def error_text(self, reply: dict[str, Any]) -> str | None:
        """Describe the error object of a reply, or return None when there is none."""
        error = reply.get("error")
        if error is None:
            return None
        message = error.get("message") if isinstance(error, dict) else None
        return self.clean(message) if isinstance(message, str) and message else "unspecified JSON-RPC error"

    def call(self, method: str, params: list[Any]) -> Any:
        """Return the result of one call; raise `RpcError` for an error reply."""
        _, reply = self.post({"jsonrpc": "2.0", "id": 1, "method": method, "params": params})
        error = self.error_text(reply)
        if error is not None:
            raise RpcError(f"{method}: {error}")
        return reply["result"]


def _quantity(value: Any, label: str) -> int:
    """Decode a canonical `0x` quantity."""
    if not isinstance(value, str) or _QUANTITY.fullmatch(value) is None:
        raise CheckError(f"{label} is not a canonical 0x quantity")
    return int(value, 16)


def _data(value: Any, label: str) -> bytes:
    """Decode a `0x` byte string."""
    if not isinstance(value, str) or _DATA.fullmatch(value) is None:
        raise CheckError(f"{label} is not 0x-prefixed, even-length hex")
    return bytes.fromhex(value[2:])


def _hash(value: Any, label: str) -> str:
    if not isinstance(value, str) or _HASH.fullmatch(value) is None:
        raise CheckError(f"{label} is not a 32-byte hash")
    return value.lower()


def _is_address(value: Any, address: bytes) -> bool:
    return isinstance(value, str) and value.lower() == prep.hx(address)


# ---------------------------------------------------------------------------
# Checks shared by the subcommands.
# ---------------------------------------------------------------------------


def _run_checks(plan: Iterable[tuple[str, Callable[[], Check]]]) -> list[dict[str, Any]]:
    """Run every check in order. A check that cannot be completed is a failed check."""
    checks = []
    for name, body in plan:
        try:
            ok, detail = body()
        except (RpcError, CheckError) as exc:
            ok, detail = False, {"error": str(exc)}
        checks.append({"name": name, "ok": ok, "detail": detail})
    return checks


def _check_chain_id(rpc: RpcClient, expected: int) -> Check:
    found = _quantity(rpc.call("eth_chainId", []), "eth_chainId result")
    return found == expected, {"expected": expected, "found": found}


def _check_client_version(rpc: RpcClient) -> Check:
    version = rpc.call("web3_clientVersion", [])
    _expect(isinstance(version, str) and version.strip() != "", "web3_clientVersion returned no text")
    return True, {"clientVersion": rpc.clean(version)}


def _check_head(rpc: RpcClient) -> Check:
    head = _quantity(rpc.call("eth_blockNumber", []), "eth_blockNumber result")
    return head > 0, {"head": head}


def _check_runtime(rpc: RpcClient, address: str, expected_codehash: str) -> Check:
    """Require the code at `address` to have the pinned keccak256."""
    code = _data(rpc.call("eth_getCode", [address, "latest"]), "eth_getCode result")
    found = prep.hx(keccak256(code))
    detail = {"address": address, "codeLength": len(code), "codehash": found, "expectedCodehash": expected_codehash}
    return found == expected_codehash, detail


def _check_debug_trace(rpc: RpcClient) -> Check:
    """Require `debug_traceCall` with the call tracer and an effective state override."""
    call = {"to": TRACE_PROBE_ACCOUNT, "data": "0x", "gas": hex(100_000)}
    config = {
        "tracer": "callTracer",
        "tracerConfig": {"onlyTopCall": False},
        "stateOverrides": {TRACE_PROBE_ACCOUNT: {"code": TRACE_PROBE_CODE}},
    }
    try:
        frame = rpc.call("debug_traceCall", [call, "latest", config])
    except RpcError as exc:
        return False, {"exposed": False, "stateOverrides": False, "error": str(exc)}
    applied = (
        isinstance(frame, dict)
        and frame.get("error") is None
        and str(frame.get("output")).lower() == TRACE_PROBE_OUTPUT
    )
    return applied, {"exposed": True, "stateOverrides": applied}


# ---------------------------------------------------------------------------
# Input files.
# ---------------------------------------------------------------------------


class Day0(NamedTuple):
    """A bundle whose signatures and template were verified again."""

    bundle: dict[str, Any]
    chain_id: int
    account: bytes
    shell: bytes
    anchor: bytes
    calldata: bytes
    transfer: bytes


def _read_json(path: Path, label: str) -> dict[str, Any]:
    try:
        document = strict_json.loads(path.read_bytes().decode("utf-8"))
    except (OSError, ValueError, RecursionError) as exc:
        raise UsageError(f"BAD_INPUT: {label}: {type(exc).__name__}") from None
    if not isinstance(document, dict):
        raise UsageError(f"BAD_INPUT: {label}: expected a JSON object")
    return document


def _same_json(left: Any, right: Any) -> bool:
    """Compare JSON types too (in Python, False == 0 and True == 1)."""
    return json.dumps(left, sort_keys=True) == json.dumps(right, sort_keys=True)


def load_bundle(path: Path) -> Day0:
    """Read a bundle and require it to equal the one derived again from its verified wire bytes."""
    bundle = _read_json(path, "--bundle")
    if bundle.get("schema") != prep.SCHEMA:
        raise UsageError("BAD_BUNDLE: schema")
    try:
        account = prep.parse_address(bundle["account"], "bundle.account")
        shell = prep.parse_address(bundle["shell"], "bundle.shell")
        anchor = prep.parse_address(bundle["anchor"], "bundle.anchor")
        chain_id = prep.require_chain_id(bundle["chainId"])
        nonce = bundle["type4"]["txNonce"]
        calldata = prep.parse_hex(bundle["migrate"]["calldata"], label="bundle.migrate.calldata")
        transfer = prep.parse_hex(bundle["postMigration"]["pqSpend"]["calldata"], label="bundle.pqSpend.calldata")
    except (KeyError, TypeError):
        raise UsageError("BAD_BUNDLE: fields") from None
    # The same derivation as `hegota_devnet1_prep check-trace`: it verifies every signature offline.
    expected = prep._verified_bundle(account, shell, anchor, chain_id, nonce, calldata, transfer)
    if not _same_json(bundle, expected):
        raise UsageError("BAD_BUNDLE: inconsistent")
    return Day0(bundle, chain_id, account, shell, anchor, calldata, transfer)


# ---------------------------------------------------------------------------
# Output files.
# ---------------------------------------------------------------------------


def _check_outputs(outputs: Sequence[Path], inputs: Sequence[Path] = (), *, overwrite: bool = False) -> None:
    """Refuse unusable output paths before any request is sent."""
    taken = list(inputs)
    for path in outputs:
        if not path.parent.is_dir():
            raise UsageError(f"BAD_OUTPUT: the directory of {path.name} does not exist")
        for other in taken:
            if path.resolve() == other.resolve() or (path.exists() and other.exists() and path.samefile(other)):
                raise UsageError("BAD_OUTPUT: the input and output files must differ")
        if os.path.lexists(path):
            if not overwrite:
                raise UsageError(f"BAD_OUTPUT: {path.name} already exists")
            if path.is_symlink() or not path.is_file():
                raise UsageError(f"BAD_OUTPUT: {path.name} is not a regular file")
            # After the migration a lost seed file is a lost account: no flag may replace one.
            if prep.SEED_SCHEMA.encode() in path.read_bytes():
                raise UsageError(f"BAD_OUTPUT: {path.name} holds reserve seeds")
        taken.append(path)


def _write_files(outputs: dict[Path, bytes], *, overwrite: bool = False) -> None:
    """Stage every file next to its destination, then rename. New files are removed again if a later one fails."""
    staged: list[tuple[Path, Path]] = []
    placed: list[Path] = []
    try:
        for path, data in outputs.items():
            descriptor, name = tempfile.mkstemp(prefix=".hegota-", suffix=".tmp", dir=path.parent)
            staged.append((Path(name), path))
            with os.fdopen(descriptor, "wb") as handle:
                handle.write(data)
                handle.flush()
                os.fsync(handle.fileno())
        for temporary, path in staged:
            if not overwrite and os.path.lexists(path):
                raise UsageError(f"BAD_OUTPUT: {path.name} already exists")
            os.replace(temporary, path)
            placed.append(path)
    except (OSError, UsageError):
        if not overwrite:
            for path in placed:
                path.unlink()
        raise
    finally:
        for temporary, _ in staged:
            temporary.unlink(missing_ok=True)


def _dump(document: Any) -> bytes:
    return (json.dumps(document, indent=2, sort_keys=True, allow_nan=False) + "\n").encode("utf-8")


def _emit(document: Any, path: Path | None, *, overwrite: bool = False) -> None:
    if path is None:
        sys.stdout.write(_dump(document).decode("utf-8"))
    else:
        _write_files({path: _dump(document)}, overwrite=overwrite)


def _announce(command: str, verdict: str, failures: Sequence[str] = ()) -> None:
    print(f"hegota_devnet1_runner: {command}: {verdict}", file=sys.stderr)
    for failure in failures:
        print(f"  - {failure}", file=sys.stderr)


def _failures(checks: Iterable[dict[str, Any]]) -> list[str]:
    return [
        check["name"] + (f": {check['detail']['error']}" if "error" in check["detail"] else "")
        for check in checks
        if not check["ok"]
    ]


# ---------------------------------------------------------------------------
# probe-live.
# ---------------------------------------------------------------------------


def _run_probe(args: argparse.Namespace, rpc: RpcClient) -> int:
    supplied = [value is not None for value in (args.logic, args.anchor, args.shell)]
    if any(supplied) and not all(supplied):
        raise UsageError("--logic, --anchor and --shell go together")
    plan: list[tuple[str, Callable[[], Check]]] = [
        ("chain_id", lambda: _check_chain_id(rpc, args.chain_id)),
        ("client_version", lambda: _check_client_version(rpc)),
        ("block_number", lambda: _check_head(rpc)),
        ("nick_factory", lambda: _check_runtime(rpc, NICK, NICK_RUNTIME_KECCAK)),
        ("slh_verifier", lambda: _check_runtime(rpc, prep.SLH_VERIFIER, prep.hx(prep.SLH_VERIFIER_CODEHASH))),
    ]
    prep.verify_slh_verifier_pin()
    if all(supplied):
        logic = prep.parse_address(args.logic, "--logic")
        anchor = prep.parse_address(args.anchor, "--anchor")
        shell = prep.parse_address(args.shell, "--shell")
        if len({logic, anchor, shell}) != 3:
            raise UsageError("--logic, --anchor and --shell must differ")
        runtime = prep.hx(keccak256(prep.shell_runtime(logic, anchor)))
        plan.append(("shell_runtime", lambda: _check_runtime(rpc, prep.hx(shell), runtime)))
    plan.append(("debug_trace_call", lambda: _check_debug_trace(rpc)))
    if args.out is not None:
        _check_outputs([args.out])

    checks = _run_checks(plan)
    verdict = "GO" if all(check["ok"] for check in checks) else "NO_GO"
    report = {
        "schema": REPORT_SCHEMA,
        "command": "probe-live",
        "rpc": PLACEHOLDER,
        "expectedChainId": args.chain_id,
        "verdict": verdict,
        "checks": checks,
        "skipped": [] if all(supplied) else ["shell_runtime"],
    }
    _emit(report, args.out)
    _announce("probe-live", verdict, _failures(checks))
    return 0 if verdict == "GO" else 1


# ---------------------------------------------------------------------------
# run-preflight.
# ---------------------------------------------------------------------------


def _run_preflight(args: argparse.Namespace, rpc: RpcClient) -> int:
    day0 = load_bundle(args.bundle)
    request = _read_json(args.preflight_json, "--preflight-json")
    if not _same_json(request, day0.bundle["preflight"]):
        raise UsageError("BAD_PREFLIGHT: the request differs from the preflight of the bundle")
    outputs = [path for path in (args.trace_out, args.out) if path is not None]
    _check_outputs(outputs, [args.bundle, args.preflight_json], overwrite=args.overwrite)

    report: dict[str, Any] = {
        "schema": REPORT_SCHEMA,
        "command": "run-preflight",
        "rpc": PLACEHOLDER,
        "chainId": day0.chain_id,
        "account": prep.hx(day0.account),
        "trace": None,
    }
    reasons = []
    try:
        matches, detail = _check_chain_id(rpc, day0.chain_id)
        if not matches:
            reasons.append(f"WRONG_CHAIN_ID: expected {detail['expected']}, found {detail['found']}")
        else:
            raw, reply = rpc.post(request)
            scrubbed = rpc.scrub(reply)
            redacted = scrubbed != reply
            saved = (json.dumps(scrubbed) + "\n").encode("utf-8") if redacted else raw
            _write_files({args.trace_out: saved}, overwrite=args.overwrite)
            digest = hashlib.sha256(saved).hexdigest()
            report["trace"] = {"file": args.trace_out.name, "sha256": digest, "redacted": redacted}
            error = rpc.error_text(reply)
            if error is not None:
                reasons.append(f"NODE_ERROR: {error}")
            # The verdict covers the saved reply, so `hegota_devnet1_prep check-trace` reaches the same one.
            reasons += [rpc.clean(reason) for reason in prep.check_trace(scrubbed, day0.account, day0.calldata)]
            if not reasons:
                report["delegateTarget"] = scrubbed["result"]["calls"][0]["to"].lower()
    except (RpcError, CheckError) as exc:
        reasons.append(f"RPC_FAILURE: {exc}")
    except RecursionError:
        reasons.append("MALFORMED_TRACE: nested too deeply")

    report["verdict"] = "NO_GO" if reasons else "GO"
    report["reasons"] = reasons
    _emit(report, args.out, overwrite=args.overwrite)
    _announce("run-preflight", report["verdict"], reasons)
    return 1 if reasons else 0


# ---------------------------------------------------------------------------
# capture-proof.
# ---------------------------------------------------------------------------


def recover_signer(digest: bytes, signature: bytes) -> bytes | None:
    """The address `ecRecover` gives for `r || s || v` without EIP-8151, or None for an invalid signature."""
    r, s = int.from_bytes(signature[:32], "big"), int.from_bytes(signature[32:64], "big")
    parity = signature[64] % 27  # v is 0, 1, 27 or 28
    if not (0 < r < K1.order and 0 < s < K1.order):
        return None
    y_squared = (r**3 + K1.b) % K1.p
    y = pow(y_squared, (K1.p + 1) // 4, K1.p)
    if y * y % K1.p != y_squared:
        return None
    if y & 1 != parity:
        y = K1.p - y
    inverse = pow(r, -1, K1.order)
    point = K1.combine((r, y), -int.from_bytes(digest, "big") * inverse, s * inverse)
    return None if point is None else keccak256(point[0].to_bytes(32, "big") + point[1].to_bytes(32, "big"))[12:]


def _fetch_mined(rpc: RpcClient, tx_hash: str, day0: Day0, calldata: bytes) -> tuple[dict[str, Any], dict[str, Any]]:
    """Fetch a successful transaction to the account with this exact calldata; return it with its proof record."""
    tx = rpc.call("eth_getTransactionByHash", [tx_hash])
    receipt = rpc.call("eth_getTransactionReceipt", [tx_hash])
    _expect(isinstance(tx, dict), "transaction not found")
    _expect(isinstance(receipt, dict), "receipt not found: the transaction is not mined")
    _expect(_hash(tx.get("hash"), "transaction hash") == tx_hash, "the node returned another transaction")
    _expect(_hash(receipt.get("transactionHash"), "receipt hash") == tx_hash, "the node returned another receipt")
    _expect(_quantity(receipt.get("status"), "receipt status") == 1, "the transaction reverted: status is not 0x1")
    gas_used = _quantity(receipt.get("gasUsed"), "receipt gasUsed")
    _expect(gas_used > 0, "receipt gasUsed is zero")

    position = {}
    for key in ("blockNumber", "transactionIndex"):
        position[key] = _quantity(receipt.get(key), f"receipt {key}")
        _expect(_quantity(tx.get(key), f"transaction {key}") == position[key], f"transaction and receipt {key} differ")
    block_hash = _hash(receipt.get("blockHash"), "receipt blockHash")
    tx_block_hash = _hash(tx.get("blockHash"), "transaction blockHash")
    _expect(tx_block_hash == block_hash, "transaction and receipt blockHash differ")

    if tx.get("chainId") is not None:
        _expect(_quantity(tx["chainId"], "transaction chainId") == day0.chain_id, "transaction chainId differs")
    for source, value in (("transaction", tx.get("to")), ("receipt", receipt.get("to"))):
        _expect(_is_address(value, day0.account), f"{source} `to` is not the account")
    _expect(_data(tx.get("input"), "transaction input") == calldata, "the input is not the calldata of the bundle")
    record = {
        "txHash": tx_hash,
        "blockHash": block_hash,
        "gasUsed": gas_used,
        "calldataBytes": len(calldata),
        "calldataKeccak": prep.hx(keccak256(calldata)),
        **position,
    }
    return tx, record


def _check_migration(rpc: RpcClient, tx_hash: str, day0: Day0) -> dict[str, Any]:
    """Require the self-sponsored Type-4 transaction of the bundle template."""
    tx, record = _fetch_mined(rpc, tx_hash, day0, day0.calldata)
    template = day0.bundle["type4"]["authorizationList"][0]
    _expect(_is_address(tx.get("from"), day0.account), "the migration was not sent by the account")
    _expect(_quantity(tx.get("type"), "transaction type") == 4, "the migration is not a Type-4 transaction")
    listed = tx.get("authorizationList")
    _expect(
        isinstance(listed, list) and len(listed) == 1 and isinstance(listed[0], dict),
        "expected exactly one authorization",
    )
    _expect(_is_address(listed[0].get("address"), day0.shell), "the authorization does not name the shell")
    chain_id = _quantity(listed[0].get("chainId"), "authorization chainId")
    _expect(chain_id == template["chainId"], "the authorization chainId differs from the bundle")
    if template["nonce"] is not None:
        nonce = _quantity(listed[0].get("nonce"), "authorization nonce")
        _expect(nonce == template["nonce"], "the authorization nonce differs from the bundle")
    return record


def _check_spend(rpc: RpcClient, tx_hash: str, day0: Day0) -> dict[str, Any]:
    tx, record = _fetch_mined(rpc, tx_hash, day0, day0.transfer)
    # An account with an 0xef0101 indicator cannot originate transactions (EIP-7851).
    _expect(not _is_address(tx.get("from"), day0.account), "the pqSpend was sent by the account, not by a relayer")
    spend = day0.bundle["postMigration"]["pqSpend"]
    return {**record, "nonce": spend["nonce"], "recipient": spend["recipient"], "valueWei": spend["valueWei"]}


def _check_account_code(rpc: RpcClient, day0: Day0, migration: dict[str, Any] | None) -> Check:
    """Require `0xef0101 || anchor` at the head and, when the node still has that state, at the migration block."""
    account, expected = prep.hx(day0.account), prep.EIP7851_PREFIX + day0.anchor
    code = _data(rpc.call("eth_getCode", [account, "latest"]), "eth_getCode result")
    detail = {**prep.classify_code(code), "atLatest": code == expected, "atMigrationBlock": "not checked"}
    if migration is not None:
        try:
            result = rpc.call("eth_getCode", [account, hex(migration["blockNumber"])])
        except RpcError:
            # A node without archive state refuses old blocks; the proof then says so.
            detail["atMigrationBlock"] = "unavailable"
        else:
            matches = _data(result, "eth_getCode result at the migration block") == expected
            detail["atMigrationBlock"] = "verified" if matches else "mismatch"
    return detail["atLatest"] and detail["atMigrationBlock"] != "mismatch", detail


def _check_ecrecover(
    rpc: RpcClient, day0: Day0, digest: bytes, signature: bytes, control: bytes, control_signer: bytes
) -> Check:
    """Require an empty reply for the old key and a normal one for the control signature."""
    replies = [
        _data(rpc.call("eth_call", prep.ecrecover_request(digest, value)["params"]), "ecRecover result")
        for value in (signature, control)
    ]
    verdict = prep.classify_ecrecover(replies[0], day0.account)
    answered = replies[1] == bytes(12) + control_signer
    detail = {
        "hash": prep.hx(digest),
        "result": verdict,
        "eip8151Restricted": verdict == "empty" and answered,
        "controlSigner": prep.hx(control_signer),
        "controlAnswered": answered,
    }
    return detail["eip8151Restricted"], detail


def _summary(proof: dict[str, Any]) -> bytes:
    """Render the human-readable summary of a passing proof."""
    migration, spend, code, probe = (proof[key] for key in ("migration", "pqSpend", "accountCode", "ecRecover"))
    client = proof["clientVersion"].replace("`", "?").replace("|", "?")
    historic = {
        "verified": "The same code was read at the migration block.",
        "unavailable": "The node no longer served the state of the migration block, so only the head was checked.",
    }[code["atMigrationBlock"]]
    rows = [
        f"| {label} | `{item['txHash']}` | {item['blockNumber']} | {item['gasUsed']:,} | {item['calldataBytes']:,} |"
        for label, item in (("Migration (Type-4)", migration), ("Relayed `pqSpend`", spend))
    ]
    lines = [
        f"# Day-0 migration proof: {proof['network']}",
        "",
        "Captured with read-only JSON-RPC calls. The values are as reported by the queried node. "
        f"[`{RECEIPTS_NAME}`]({RECEIPTS_NAME}) holds the complete record.",
        "",
        f"- Chain ID: `{proof['chainId']}`",
        f"- Client: `{client}`",
        f"- RPC endpoint: `{proof['rpc']}`",
        f"- Account: `{proof['account']}`",
        f"- Shell: `{proof['shell']}`",
        f"- Anchor: `{proof['anchor']}`",
        "",
        "## Transactions",
        "",
        "Both receipts have status `0x1`, and both inputs equal the calldata of the verified bundle.",
        "",
        "| Transaction | Hash | Block | Gas used | Calldata bytes |",
        "|---|---|---|---|---|",
        *rows,
        "",
        f"The `pqSpend` at nonce {spend['nonce']} carries one call: {spend['valueWei']} wei to `{spend['recipient']}`.",
        "",
        "## Account code (EIP-7851)",
        "",
        f"`eth_getCode` returned `0xef0101` followed by the anchor (kind `{code['kind']}`, {code['codeLength']} bytes, "
        f"code hash `{code['codehash']}`). {historic}",
        "",
        "## `ecRecover` (EIP-8151)",
        "",
        f"For a valid signature of the old key over `{probe['hash']}`, the precompile returned empty output (`0x`). "
        "The same signature with the other parity still recovered "
        f"`{probe['controlSigner']}`, so the precompile was answering.",
        "",
    ]
    return "\n".join(lines).encode("utf-8")


def _run_capture(args: argparse.Namespace, rpc: RpcClient) -> int:
    migrate_tx = prep.hx(prep.parse_hex(args.migrate_tx, 32, "--migrate-tx"))
    spend_tx = prep.hx(prep.parse_hex(args.spend_tx, 32, "--spend-tx"))
    if migrate_tx == spend_tx:
        raise UsageError("--migrate-tx and --spend-tx must differ")
    digest = prep.parse_hex(args.ecrecover_hash, 32, "--ecrecover-hash")
    signature = prep.parse_hex(args.ecrecover_sig, 65, "--ecrecover-sig")
    prep.ecrecover_request(digest, signature)  # refuses an invalid v
    day0 = load_bundle(args.bundle)
    if recover_signer(digest, signature) != day0.account:
        raise UsageError("BAD_SIGNATURE: --ecrecover-sig does not recover to the account of the bundle")
    # Same r and s, other parity: a valid signature of an unrelated address that nobody holds the key of.
    control = signature[:64] + bytes([28 - signature[64] % 27])
    control_signer = recover_signer(digest, control)
    if control_signer is None:
        raise UsageError("BAD_SIGNATURE: no control signature; sign another hash")
    receipts_path, summary_path = args.out_dir / RECEIPTS_NAME, args.out_dir / SUMMARY_NAME
    if os.path.lexists(args.out_dir):
        if not args.out_dir.is_dir():
            raise UsageError("BAD_OUTPUT: --out-dir is not a directory")
        _check_outputs([receipts_path, summary_path], [args.bundle])

    records: dict[str, dict[str, Any]] = {}

    def migration() -> Check:
        records["migration"] = _check_migration(rpc, migrate_tx, day0)
        return True, records["migration"]

    def spend() -> Check:
        records["pqSpend"] = _check_spend(rpc, spend_tx, day0)
        return True, records["pqSpend"]

    def order() -> Check:
        _expect(len(records) == 2, "needs both transactions")
        first, second = (
            [records[name]["blockNumber"], records[name]["transactionIndex"]] for name in ("migration", "pqSpend")
        )
        return first < second, {"migration": first, "pqSpend": second}

    checks = _run_checks(
        (
            ("chain_id", lambda: _check_chain_id(rpc, day0.chain_id)),
            ("client_version", lambda: _check_client_version(rpc)),
            ("migration", migration),
            ("pq_spend", spend),
            ("spend_after_migration", order),
            ("account_code", lambda: _check_account_code(rpc, day0, records.get("migration"))),
            ("ecrecover", lambda: _check_ecrecover(rpc, day0, digest, signature, control, control_signer)),
        )
    )
    report: dict[str, Any] = {
        "schema": REPORT_SCHEMA,
        "command": "capture-proof",
        "rpc": PLACEHOLDER,
        "checks": checks,
        "files": [],
    }
    if not all(check["ok"] for check in checks):
        _emit({**report, "verdict": "NO_GO"}, None)
        _announce("capture-proof", "NO_GO, no proof written", _failures(checks))
        return 1

    details = {check["name"]: check["detail"] for check in checks}
    proof = {
        "schema": PROOF_SCHEMA,
        "verdict": "PASS",
        "network": day0.bundle["network"],
        "chainId": day0.chain_id,
        "rpc": PLACEHOLDER,
        "clientVersion": details["client_version"]["clientVersion"],
        "account": prep.hx(day0.account),
        "shell": prep.hx(day0.shell),
        "anchor": prep.hx(day0.anchor),
        "migration": records["migration"],
        "pqSpend": records["pqSpend"],
        "accountCode": details["account_code"],
        "ecRecover": details["ecrecover"],
        "checks": [check["name"] for check in checks],
    }
    outputs = {receipts_path: _dump(proof), summary_path: _summary(proof)}
    args.out_dir.mkdir(parents=True, exist_ok=True)
    _write_files(outputs)
    _emit({**report, "verdict": "PASS", "files": [path.name for path in outputs]}, None)
    _announce("capture-proof", "PASS")
    return 0


# ---------------------------------------------------------------------------
# Command line.
# ---------------------------------------------------------------------------


class _Parser(argparse.ArgumentParser):
    def error(self, message: str) -> None:
        # argparse can echo a misplaced value, which may be the endpoint.
        super().error(redact_and_truncate(message, MESSAGE_LIMIT))


def _chain_id(text: str) -> int:
    if re.fullmatch(r"[0-9]{1,78}", text) is None or not 0 < int(text) <= prep.MAX_UINT256:
        raise argparse.ArgumentTypeError("expected a positive decimal chain ID")
    return int(text)


def _local_path(text: str) -> Path:
    if "://" in text:
        raise argparse.ArgumentTypeError("expected a local file path")
    return Path(text)


def _parser() -> argparse.ArgumentParser:
    parser = _Parser(
        prog="hegota_devnet1_runner", description="Read-only Day-0 checks on a live endpoint.", allow_abbrev=False
    )
    commands = parser.add_subparsers(dest="command", required=True)

    def add(name: str, text: str) -> argparse.ArgumentParser:
        command = commands.add_parser(name, allow_abbrev=False, help=text)
        command.add_argument("--rpc-url", required=True, metavar="URL", help="https:// JSON-RPC endpoint")
        command.add_argument(
            "--allow-insecure-rpc", action="store_true", help="accept a plain http:// endpoint (a local node, say)"
        )
        return command

    probe = add("probe-live", "qualify an endpoint for the Day-0 run")
    probe.add_argument(
        "--chain-id",
        type=_chain_id,
        default=prep.HEGOTA_DEVNET1_CHAIN_ID,
        metavar="INT",
        help=f"expected chain ID (default: {prep.HEGOTA_DEVNET1_CHAIN_ID})",
    )
    probe.add_argument("--logic", metavar="ADDR", help="the deployed Glaux7851Migration")
    probe.add_argument("--anchor", metavar="ADDR", help="the anchor clone")
    probe.add_argument("--shell", metavar="ADDR", help="the deployed Glaux7851Shell")
    probe.add_argument("--out", type=_local_path, metavar="FILE", help="new report file (default: standard output)")

    preflight = add("run-preflight", "send the preflight trace request and judge the reply")
    preflight.add_argument("--bundle", type=_local_path, required=True, metavar="FILE")
    preflight.add_argument("--preflight-json", type=_local_path, required=True, metavar="FILE")
    preflight.add_argument("--trace-out", type=_local_path, required=True, metavar="FILE", help="save the reply here")
    preflight.add_argument("--out", type=_local_path, metavar="FILE", help="report file (default: standard output)")
    preflight.add_argument("--overwrite", action="store_true", help="replace existing --trace-out and --out files")

    capture = add("capture-proof", "verify the migrated account and write the proof files")
    capture.add_argument("--bundle", type=_local_path, required=True, metavar="FILE")
    capture.add_argument("--migrate-tx", required=True, metavar="HASH", help="the Type-4 migration transaction")
    capture.add_argument("--spend-tx", required=True, metavar="HASH", help="the relayed pqSpend transaction")
    capture.add_argument("--ecrecover-hash", required=True, metavar="HEX32", help="hash signed by the old key")
    capture.add_argument("--ecrecover-sig", required=True, metavar="HEX65", help="its signature, r || s || v")
    capture.add_argument("--out-dir", type=_local_path, required=True, metavar="DIR")
    return parser


def main(argv: list[str] | None = None, transport: Transport = http_transport) -> int:
    """Run the command line and return the exit code; `transport` replaces HTTP in the tests."""
    parser = _parser()
    # Unknown arguments are not echoed: a misplaced one may be the endpoint.
    args, unknown = parser.parse_known_args(argv)
    if unknown:
        parser.error("unrecognized arguments")
    handlers = {"probe-live": _run_probe, "run-preflight": _run_preflight, "capture-proof": _run_capture}
    try:
        try:
            validate_rpc_url(args.rpc_url, allow_insecure_http=args.allow_insecure_rpc)
        except ValueError as exc:
            raise UsageError(f"--rpc-url: {exc}") from None
        return handlers[args.command](args, RpcClient(args.rpc_url, transport))
    except (UsageError, prep.PrepError) as exc:
        print(f"hegota_devnet1_runner: {redact(str(exc), args.rpc_url)}", file=sys.stderr)
        return 2
    except OSError as exc:
        print(f"hegota_devnet1_runner: OUTPUT_FAILED: {type(exc).__name__}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
