"""Build a PQ-AA compatibility matrix from read-only probe reports, offline.

    python -m scripts.tools.render_pq_aa_matrix report.json other.json \
        --json-out matrix.json --md-out matrix.md

The evidence digest covers the UTF-8 compact JSON array of the complete
reports, with sorted object keys, bundlers sorted by name and reports sorted
by their canonical encoding. It identifies the inputs, without authenticating
their origin. Neither artifact includes RPC error text or input paths.
"""

import argparse
import hashlib
import html
import json
import math
import os
import re
import stat
import sys
import tempfile
import unicodedata
from contextlib import ExitStack
from pathlib import Path
from typing import Any, NoReturn
from urllib.parse import unquote

SCHEMA = "bundler-erc6492-probe/1"
ENTRYPOINT_V07 = "0x0000000071727de22e5e9d8baf0edac6f37da032"
NETWORKS = {
    11155111: "Ethereum Sepolia",
    421614: "Arbitrum Sepolia",
    84532: "Base Sepolia",
    11155420: "OP Sepolia",
}
MAX_REPORT_BYTES = 1 << 20
MAX_TOTAL_BYTES = 8 << 20
GAS_LIMIT = 500_000
SIZE_LIMIT = 8_192
UNTESTED = "untested"
COMMON = {"ok", "chain_id", "error", "latency_ms"}
BUNDLER = COMMON | {"name", "entrypoint", "gas_estimate"}
VERIFIER = COMMON | {"mode", "validator_address", "is_erc6492_wrapped", "valid"}
REQUIRED_GAS = {"preVerificationGas", "verificationGasLimit", "callGasLimit"}
OPTIONAL_GAS = {"paymasterVerificationGasLimit", "paymasterPostOpGasLimit"}
MODES = ("deployed", "deployless")


class InvalidReport(ValueError):
    """A validation diagnostic that is safe to print."""


def _unique(pairs: list[tuple[str, Any]]) -> dict:
    result = dict(pairs)
    if len(result) != len(pairs):
        raise InvalidReport("duplicate JSON key")
    return result


def _nonfinite(_: str) -> NoReturn:
    raise InvalidReport("non-finite number")


def _finite(text: str) -> float:
    value = float(text)
    if not math.isfinite(value):
        _nonfinite(text)
    return value


def _decode(data: bytes) -> dict:
    text = data.decode("utf-8")
    # Bound recursion before the decoder allocates nested containers. The
    # deepest path in a probe is report -> bundlers -> bundler -> gas_estimate.
    depth, quoted = 0, False
    for token in re.finditer(r'\\.|"|[\[\]{}]', text):
        char = token[0]
        if char == '"':
            quoted = not quoted
        elif not quoted and char in "[{":
            depth += 1
            if depth > 4:
                raise InvalidReport("excessive JSON nesting")
        elif not quoted and char in "]}":
            depth -= 1
    return json.loads(text, object_pairs_hook=_unique, parse_constant=_nonfinite, parse_float=_finite)


def read_reports(paths: list[Path]) -> list[dict]:
    reports = []
    remaining = MAX_TOTAL_BYTES
    for path in paths:
        limit = min(remaining, MAX_REPORT_BYTES)
        with path.open("rb") as stream:
            data = stream.read(limit + 1)
        if len(data) > limit:
            raise InvalidReport("input size limit exceeded")
        remaining -= len(data)
        try:
            reports.append(_decode(data))
        except InvalidReport:
            raise
        except (ValueError, RecursionError):
            raise InvalidReport("invalid UTF-8 JSON report") from None
    return reports


# The producer's endpoint diagnostics can mention a bare scheme such as
# "http://" without a host. Reject URLs and userinfo in both free-text fields.
_ENDPOINT = re.compile(r"://\S|www\.|[^\s:]+:[^\s@]+@", re.IGNORECASE)
# Only labels are published. RPC errors routinely contain long hex strings
# and phrases such as "basic validation failed".
_CREDENTIAL = re.compile(
    r"(?:authorization|auth|token|secret|password|passwd|pwd|credential|bearer|basic|key|cookie|session|"
    r"project[_-]?id|client[_-]?id|[?&][\w-]+)[\"']?[\s:=._-]+[\"']?(?!<redacted>)[^\s:=._\-\"']|"
    r"(?:sk[-_]|gh[pousr]_|github_pat_|AKIA|ASIA|AIza|xox[baprs]-|eyJ)[a-z0-9_-]{6,}|"
    r"[a-z0-9_-]{32,}",
    re.IGNORECASE,
)


def _check_text(value: Any) -> None:
    if not isinstance(value, str) or not 1 <= len(value) <= 300 or not value.strip():
        raise InvalidReport("invalid probe text")
    if any(unicodedata.category(c) in {"Cc", "Cs", "Cf"} for c in value):
        raise InvalidReport("invalid text character")
    text = unicodedata.normalize("NFKC", html.unescape(unquote(value)))
    if _ENDPOINT.search(value) or _ENDPOINT.search(text):
        raise InvalidReport("possible endpoint in report")


def _inspect(value: Any, seen: set[str], depth: int = 0) -> None:
    """Detect reused evidence before rejecting even singleton hashes under v1."""
    if isinstance(value, (dict, list)):
        if depth >= 4:  # report -> bundlers -> bundler -> gas_estimate
            raise InvalidReport("excessive JSON nesting")
        if isinstance(value, dict):
            for field in ("tx_hash", "user_op_hash"):
                digest = value.get(field)
                if digest is not None:
                    if not isinstance(digest, str) or not re.fullmatch(r"0x[0-9a-fA-F]{64}", digest):
                        raise InvalidReport("invalid evidence hash")
                    if digest.lower() in seen:
                        raise InvalidReport("reused evidence hash")
                    seen.add(digest.lower())
            value = value.values()
        for item in value:
            _inspect(item, seen, depth + 1)


def _fields(obj: Any, required: set[str], optional: set[str] | frozenset[str] = frozenset()) -> None:
    if not isinstance(obj, dict) or not required <= obj.keys() <= required.union(optional):
        raise InvalidReport("missing or unexpected fields")


def _uint64(value: Any) -> int:
    if type(value) is not int or not 0 <= value < 2**64:
        raise InvalidReport("expected an unsigned 64-bit integer")
    return value


def assess_limits(gas: dict | None, signature_bytes: int | None) -> dict:
    """Compare only observed quantities. The v1 probe omits signature length."""
    gas_status = size_status = UNTESTED
    if gas is not None:
        _fields(gas, REQUIRED_GAS, OPTIONAL_GAS)
        for key, value in gas.items():
            if _uint64(value) == 0 and key in REQUIRED_GAS:
                raise InvalidReport("required gas estimates must be positive")
        highest = max(gas["verificationGasLimit"], gas.get("paymasterVerificationGasLimit", 0))
        gas_status = "pass" if highest < GAS_LIMIT else "fail"
    if signature_bytes is not None:
        size_status = "pass" if _uint64(signature_bytes) <= SIZE_LIMIT else "fail"
    return {"lim_060": gas_status, "signature_size_check": size_status}


def _common(item: dict) -> None:
    chain = item["chain_id"]
    if chain is not None and (type(chain) is not int or not 0 < chain < 2**256):
        raise InvalidReport("invalid chain ID")
    if type(item["ok"]) is not bool:
        raise InvalidReport("invalid probe status")
    if item["error"] is not None:
        _check_text(item["error"])
    ms = item["latency_ms"]
    if ms is not None and (type(ms) not in (int, float) or not 0 <= ms < 2**64):
        raise InvalidReport("invalid latency")


def _bundler(item: dict) -> None:
    _fields(item, BUNDLER)
    _common(item)
    label = item["name"]
    _check_text(label)
    if (
        not re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9_.-]*", label)
        or label.lower() in {UNTESTED, "pass", "fail", "error"}
        or _CREDENTIAL.search(label)
    ):
        raise InvalidReport("invalid or redacted bundler label")
    ep = item["entrypoint"]
    if ep is not None and (ep != ENTRYPOINT_V07 or item["chain_id"] is None):
        raise InvalidReport("invalid EntryPoint evidence")
    timed = item["latency_ms"] is not None
    if item["ok"] != (item["error"] is None) or (ep is not None) != (timed or item["ok"]):
        raise InvalidReport("inconsistent bundler status")
    if (item["gas_estimate"] is not None) != (timed and item["ok"]):
        raise InvalidReport("inconsistent gas estimate")
    assess_limits(item["gas_estimate"], None)


def _verifier(item: dict) -> None:
    _fields(item, VERIFIER)
    _common(item)
    if item["mode"] not in MODES or type(item["is_erc6492_wrapped"]) is not bool:
        raise InvalidReport("invalid verifier mode or wrapping flag")
    address = item["validator_address"]
    if address is not None:
        if item["mode"] != "deployed" or not isinstance(address, str) or not re.fullmatch(r"0x[a-f0-9]{40}", address):
            raise InvalidReport("invalid validator address")
    elif item["mode"] == "deployed" and (item["latency_ms"] is not None or item["chain_id"] is not None):
        raise InvalidReport("missing validator address")
    valid = item["valid"]
    if valid is None:
        if item["ok"] or item["error"] is None:
            raise InvalidReport("missing verifier verdict")
    elif valid is not item["ok"] or item["error"] is not None or item["latency_ms"] is None:
        raise InvalidReport("inconsistent verifier verdict")


def _validate(report: dict) -> None:
    _fields(report, {"schema", "ok", "bundlers", "erc6492"})
    items, verifier = report["bundlers"], report["erc6492"]
    if report["schema"] != SCHEMA or not isinstance(items, list) or not (items or verifier is not None):
        raise InvalidReport("expected a nonempty bundler-erc6492-probe/1 report")
    for item in items:
        _bundler(item)
    if len({item["name"] for item in items}) != len(items):
        raise InvalidReport("duplicate bundler label")
    # The CLI passes the same optional UserOperation to every bundler.
    reached = [item for item in items if item["entrypoint"] is not None]
    if len({item["latency_ms"] is not None for item in reached}) > 1:
        raise InvalidReport("inconsistent UserOp estimation stages")
    if verifier is not None:
        _verifier(verifier)
        # A timed call with a checked chain implies --chain-id was supplied
        # for the entire invocation. Mismatches stop before EntryPoint discovery.
        if verifier["latency_ms"] is not None and verifier["chain_id"] is not None:
            if any(item["chain_id"] != verifier["chain_id"] for item in reached):
                raise InvalidReport("inconsistent checked chain IDs")
    if report["ok"] is not (all(item["ok"] for item in items) and (verifier is None or verifier["ok"])):
        raise InvalidReport("inconsistent report status")


def canonical(value: Any) -> str:
    return json.dumps(value, sort_keys=True, ensure_ascii=False, allow_nan=False, separators=(",", ":"))


def _bundler_row(label: str | None, item: dict | None) -> dict:
    gas = item and item["gas_estimate"]
    status = ep = estimate = UNTESTED
    if item:
        status = "pass" if item["ok"] else "error"
        if item["entrypoint"]:
            ep = "supported"
        if item["latency_ms"] is not None:
            estimate = "estimated" if gas else "error"
    return {
        "bundler_label": label,
        "status": status,
        "entrypoint_v07": ep,
        "user_op_estimate": estimate,
        "gas_estimate": gas,
        "lim_060": assess_limits(gas, None)["lim_060"],
        "p256_0x100": UNTESTED,
        "p256_software_fallback": UNTESTED,
        "signatures": {
            scheme: {"signature_bytes": UNTESTED, **assess_limits(None, None)} for scheme in ("SLH-DSA", "STARK")
        },
    }


def _verifier_row(mode: str, item: dict | None) -> dict:
    verdict = wrapped = UNTESTED
    if item:
        verdict = "error" if item["valid"] is None else ("valid" if item["valid"] else "invalid")
        if item["latency_ms"] is not None:
            wrapped = "yes" if item["is_erc6492_wrapped"] else "no"
    return {
        "mode": mode,
        "validator_address": item and item["validator_address"],
        "wrapped": wrapped,
        "verdict": verdict,
        "erc6492": verdict if wrapped == "yes" else UNTESTED,
        "third_party": UNTESTED,
    }


def build_matrix(reports: list[dict]) -> dict:
    """Index bundlers by chain and label. Verifier calls are independent of bundlers."""
    if not reports:
        raise InvalidReport("no input reports")
    hashes = set()
    for report in reports:
        _inspect(report, hashes)
    if hashes:
        raise InvalidReport("read-only probes cannot contain transaction or UserOp hashes")

    encoded = []
    bundlers, verifiers = {}, {}
    without_chain_id = out_of_scope = unassigned = 0
    for report in reports:
        _validate(report)
        items = sorted(report["bundlers"], key=lambda b: b["name"])
        encoded.append(canonical({**report, "bundlers": items}))
        verifier = report["erc6492"]
        # Count exclusions per probe before reserving any network slots.
        for item in [*items, verifier]:
            if item is None:
                continue
            chain = item["chain_id"]
            if chain is None:
                without_chain_id += 1
            elif chain not in NETWORKS:
                out_of_scope += 1
            elif item is verifier and item["latency_ms"] is None:
                # A chain check can record the wrong network and abort before eth_call.
                unassigned += 1
            elif item is verifier:
                slot = chain, item["mode"]
                if slot in verifiers:
                    raise InvalidReport("duplicate verifier slot")
                verifiers[slot] = item
            else:
                slot = chain, item["name"]
                if slot in bundlers:
                    raise InvalidReport("duplicate bundler slot")
                bundlers[slot] = item

    labels = sorted({label for _, label in bundlers}) or [None]
    networks = []
    for chain, name in NETWORKS.items():
        networks.append(
            {
                "network": name,
                "chain_id": chain,
                "bundlers": [_bundler_row(label, bundlers.get((chain, label))) for label in labels],
                "verifiers": [_verifier_row(mode, verifiers.get((chain, mode))) for mode in MODES],
            }
        )
    payload = "[" + ",".join(sorted(encoded)) + "]"
    return {
        "schema": "pq-aa-matrix/1",
        "evidence_sha256": hashlib.sha256(payload.encode()).hexdigest(),
        "limits": {"verification_gas_exclusive": GAS_LIMIT, "signature_bytes_inclusive": SIZE_LIMIT},
        "networks": networks,
        "probes_without_chain_id": without_chain_id,
        "probes_out_of_scope": out_of_scope,
        "probes_unassigned": unassigned,
    }


_ESCAPES = str.maketrans({c: f"&#{ord(c)};" for c in r"\|`*_~[]()!#:$"})


def _cell(value: Any) -> str:
    text = " ".join(str(value).split())
    return html.escape(text).translate(_ESCAPES)


def _row(*values: Any) -> str:
    return "| " + " | ".join(map(_cell, values)) + " |"


def _header(*columns: str) -> list[str]:
    return [_row(*columns), _row(*["---"] * len(columns))]


def render_markdown(matrix: dict) -> str:
    lines = [
        "# PQ-AA compatibility matrix",
        "",
        "These read-only probes check EntryPoint support, gas estimates and signature verification. "
        "They provide no evidence of mempool admission or on-chain inclusion.",
        "",
        "The input files provide self-reported offline evidence, and `evidence_sha256` pins their exact "
        "canonical contents without independently verifying RPC state.",
        "",
        f"Evidence SHA-256: `{matrix['evidence_sha256']}`",
        "",
        "## ERC-4337 bundlers",
        "",
        f"LIM-060 requires each reported account and paymaster verification gas limit to be below {GAS_LIMIT:,}. "
        "The probe does not identify which P-256 implementation ran.",
        "",
        *_header(
            "Network",
            "Chain ID",
            "Bundler",
            "Probe",
            "EntryPoint v0.7",
            "UserOp estimate",
            "Verification gas",
            "Paymaster verification gas",
            "LIM-060",
            "P-256 0x100",
            "P-256 software fallback",
        ),
    ]
    sizes = _header("Network", "Bundler", "Scheme", "Signature bytes", "Size check", "LIM-060")
    verifiers = _header("Network", "Mode", "Validator", "Wrapped", "Call result", "ERC-6492", "Third-party verifier")
    for network in matrix["networks"]:
        name = network["network"]
        for item in network["bundlers"]:
            label = item["bundler_label"] or UNTESTED
            gas = item["gas_estimate"] or {}
            lines.append(
                _row(
                    name,
                    network["chain_id"],
                    label,
                    item["status"],
                    item["entrypoint_v07"],
                    item["user_op_estimate"],
                    gas.get("verificationGasLimit", UNTESTED),
                    gas.get("paymasterVerificationGasLimit", UNTESTED),
                    item["lim_060"],
                    item["p256_0x100"],
                    item["p256_software_fallback"],
                )
            )
            for scheme, checks in item["signatures"].items():
                sizes.append(
                    _row(
                        name,
                        label,
                        scheme,
                        checks["signature_bytes"],
                        checks["signature_size_check"],
                        checks["lim_060"],
                    )
                )
        for call in network["verifiers"]:
            address = call["validator_address"] or ("—" if call["mode"] == "deployless" else UNTESTED)
            verifiers.append(
                _row(
                    name, call["mode"], address, call["wrapped"], call["verdict"], call["erc6492"], call["third_party"]
                )
            )
    lines.extend(
        [
            "",
            "## ERC-6492 universal verifier",
            "",
            "Only wrapped signatures count toward ERC-6492. The report does not establish who operates the verifier.",
            "",
            *verifiers,
            "",
            "## Post-quantum signatures",
            "",
            f"The size check compares the signature against {SIZE_LIMIT:,} B (inclusive). "
            "ERC-7562 also requires the entire packed UserOp to fit. The report omits signature sizes and schemes, "
            "so gas estimates cannot establish scheme-specific compliance.",
            "",
            *sizes,
            "",
            f"Network results exclude probes without a chain ID ({matrix['probes_without_chain_id']}), "
            f"probes outside the four networks ({matrix['probes_out_of_scope']}) and "
            f"unassigned verifier probes that stopped before eth_call ({matrix['probes_unassigned']}).",
        ]
    )
    return "\n".join(lines) + "\n"


def _check_paths(inputs: list[Path], outputs: tuple[Path, Path]) -> None:
    names, files = set(), set()
    for path in [*outputs, *inputs]:
        if any(part.is_symlink() for part in (path, *path.parents)):
            raise InvalidReport("symlinks are not allowed")
        name = unicodedata.normalize("NFD", str(path.resolve())).casefold()
        if name in names:
            raise InvalidReport("colliding file paths")
        names.add(name)
        try:
            info = path.stat()
        except FileNotFoundError:
            if path in outputs:
                continue
            raise
        identity = info.st_dev, info.st_ino
        if not stat.S_ISREG(info.st_mode) or identity in files:
            raise InvalidReport("expected distinct regular files")
        files.add(identity)


def _stage(stack: ExitStack, path: Path, text: str) -> Path:
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as stream:
        staged = Path(stream.name)
        stack.callback(staged.unlink, missing_ok=True)
        stream.write(text.encode())
        stream.flush()
        os.fsync(stream.fileno())
    return staged


def write_outputs(inputs: list[Path], json_out: Path, md_out: Path) -> None:
    """Stage both files before replacing either. Keep the old first file until both installs succeed."""
    _check_paths(inputs, (json_out, md_out))
    matrix = build_matrix(read_reports(inputs))
    with ExitStack() as stack:
        first = _stage(stack, json_out, canonical(matrix) + "\n")
        second = _stage(stack, md_out, render_markdown(matrix))
        backup = None
        if json_out.exists():
            backup = first.with_suffix(".previous")
            os.link(json_out, backup)
        try:
            os.replace(first, json_out)
            try:
                os.replace(second, md_out)
            except OSError:
                if backup is None:
                    json_out.unlink()
                else:
                    # Preserve the backup for recovery if restoration itself fails.
                    restore, backup = backup, None
                    os.replace(restore, json_out)
                raise
        finally:
            if backup is not None:
                backup.unlink()


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("reports", type=Path, nargs="+")
    parser.add_argument("--json-out", type=Path, required=True)
    parser.add_argument("--md-out", type=Path, required=True)
    args, unknown = parser.parse_known_args(argv)
    if unknown:
        parser.error("unrecognized arguments")
    try:
        write_outputs(args.reports, args.json_out, args.md_out)
    except InvalidReport as exc:
        print(f"Cannot build matrix: {exc}", file=sys.stderr)
        return 2
    except (OSError, ValueError):
        print("Cannot read reports or install matrix files.", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
