"""Check v0.12.0 repository inputs offline. Exit 0 means only the offline gates passed.

Use --evidence 46=report.json (repeat for issues 3, 4, 46, 47 or 5) to inventory
local JSON objects by SHA-256. The input limit is 4 MiB per file. Report contents
and live outcomes remain unverified. SDK scripts are reported without execution.
Exit 1 indicates failed checks, exit 2 invalid arguments or CLI paths.
"""

import argparse
import hashlib
import json
import math
import os
import re
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SCHEMA = "glaux-release-readiness/1"
CHAINS = (11155111, 421614, 84532, 11155420)
RECORDS = {chain: f"deploy/chains/{chain}.json" for chain in CHAINS}
CORE = {
    "F": "P256Verifier",
    "V": "GlauxSlhVerifier",
    "C": "GlauxChecks",
    "R": "GlauxCold",
    "I": "GlauxAccount",
    "E": "GlauxEntry",
}
LOCK = "codehash.lock"
PACKAGE = "sdk/package.json"
REQUIRED = (
    "docs/device-probe/index.html",
    "docs/adr-pre-canonical-v1.md",
    "docs/add-a-chain.md",
    "scripts/tools/verify_device_probe.py",
    "scripts/tools/verify_recovery_proof.py",
)
ISSUES = {
    "#3": "Per-network cost measurements",
    "#4": "ERC-4337 bundler testing",
    "#46": "Live recovery",
    "#47": "Live interoperability",
    "#5": "SDK npm publication",
}
MAX_BYTES = 4 * 1024 * 1024


class Finding(Exception):
    """Fixed diagnostic safe to include in a report."""


def require(condition, message):
    if not condition:
        raise Finding(message)


def unique_object(pairs):
    obj = dict(pairs)
    require(len(obj) == len(pairs), "duplicate JSON key")
    return obj


def finite_number(text):
    number = float(text)
    require(math.isfinite(number), "non-finite JSON number")
    return number


def read_object(path):
    """Bound reads and keep paths, parser exceptions and untrusted keys out of diagnostics."""
    try:
        require(path.is_file() and not path.is_symlink(), "expected a regular file")
        with path.open("rb") as stream:
            raw = stream.read(MAX_BYTES + 1)
        require(len(raw) <= MAX_BYTES, "JSON exceeds 4 MiB")
        data = json.loads(
            raw.decode("utf-8"),
            object_pairs_hook=unique_object,
            parse_constant=finite_number,
            parse_float=finite_number,
        )
    except OSError as exc:
        raise Finding("cannot read file") from exc
    except (ValueError, RecursionError, OverflowError) as exc:
        raise Finding("invalid JSON") from exc
    require(isinstance(data, dict), "expected a JSON object")
    return data, raw


def nonzero_hex(value, size):
    return (
        isinstance(value, str)
        and len(value) == 2 + size * 2
        and re.fullmatch("0x[0-9a-fA-F]+", value)
        and int(value, 16) != 0
    )


def check_record(record, chain):
    fields = {"chain_id", "manifest_schema", "canonical", "addresses", "verified_codehashes", "tx_hashes"}
    require(record.keys() == fields, "invalid chain record fields")
    require(type(record["chain_id"]) is int and record["chain_id"] == chain, "wrong chain_id")
    require(record["manifest_schema"] == "create2-dag-manifest/1", "unexpected manifest_schema")
    require(record["canonical"] is False, "expected pre-canonical deployment")
    for field, size in (("addresses", 20), ("verified_codehashes", 32), ("tx_hashes", 32)):
        values = record[field]
        require(isinstance(values, dict) and values.keys() <= CORE.keys(), f"invalid {field} roles")
        # A broadcast only records transactions for roles deployed during that run.
        if field != "tx_hashes":
            require(values.keys() == CORE.keys(), f"incomplete {field}")
        for role, value in values.items():
            require(nonzero_hex(value, size), f"invalid {field}.{role}")
    addresses = record["addresses"]
    require(len({addr.lower() for addr in addresses.values()}) == len(CORE), "duplicate core address")
    return addresses


def check_lock(lock):
    # Mirror the v1 lock format without importing the build tool's eth_utils dependency.
    require(lock.keys() == {"version", "contracts"}, "invalid lock fields")
    require(type(lock["version"]) is int and lock["version"] == 1, "invalid lock version")
    contracts = lock["contracts"]
    require(isinstance(contracts, list), "expected contracts array")
    fields = {"name", "runtime_keccak", "initcode_keccak", "solc", "via_ir", "canonical"}
    names = set()
    for entry in contracts:
        require(isinstance(entry, dict) and entry.keys() == fields, "invalid contract entry")
        name = entry["name"]
        require(isinstance(name, str) and re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", name), "invalid contract name")
        require(name not in names, "duplicate contract name")
        names.add(name)
        label = name if name in CORE.values() else "contract"
        require(isinstance(entry["solc"], str) and entry["solc"].strip(), f"invalid {label}.solc")
        for field in ("via_ir", "canonical"):
            require(type(entry[field]) is bool, f"invalid {label}.{field}")
        for field in ("runtime_keccak", "initcode_keccak"):
            require(nonzero_hex(entry[field], 32), f"invalid {label}.{field}")
    for name in CORE.values():
        require(name in names, f"missing {name}")


def check_sdk(package):
    require(package.get("name") == "@glaux-eth/sdk", "unexpected SDK package name")
    version = package.get("version")
    require(
        isinstance(version, str)
        and len(version) <= 128
        and re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+(?:-[\w.-]+)?(?:\+[\w.-]+)?", version, re.ASCII),
        "invalid SDK version",
    )
    publish = package.get("publishConfig")
    require(isinstance(publish, dict) and publish.get("access") == "public", "expected public publishConfig.access")
    for obj in (package, publish):
        require(obj.get("private", False) is False and "unpublished" not in obj, "private or unpublished SDK")
    scripts = package.get("scripts")
    require(isinstance(scripts, dict), "expected scripts object")
    commands = {}
    for key in ("build", "test"):
        command = scripts.get(key)
        require(isinstance(command, str) and command.strip(), f"missing scripts.{key}")
        commands[key] = command
    return {"version": version, "scripts": commands, "forbidden_fields": 0}


def verify(root, evidence):
    errors = []
    records = {}
    for chain, filename in RECORDS.items():
        try:
            record, _ = read_object(root / filename)
            records[chain] = check_record(record, chain)
        except Finding as exc:
            errors.append(f"{filename}: {exc}")

    shared = {}
    if records:
        first = next(iter(records))
        for chain, addresses in records.items():
            mismatches = [role for role in CORE if addresses[role] != records[first][role]]
            if mismatches:
                errors.append(f"{RECORDS[chain]}: CREATE2 addresses differ from {first} for {', '.join(mismatches)}")
        if not errors:
            shared = records[first]

    sdk = None
    try:
        lock, _ = read_object(root / LOCK)
        check_lock(lock)
    except Finding as exc:
        errors.append(f"{LOCK}: {exc}")
    try:
        package, _ = read_object(root / PACKAGE)
        sdk = check_sdk(package)
    except Finding as exc:
        errors.append(f"{PACKAGE}: {exc}")

    for filename in REQUIRED:
        path = root / filename
        try:
            present = path.is_file() and not path.is_symlink() and path.stat().st_size > 0
        except OSError:
            present = False
        if not present:
            errors.append(f"{filename}: expected a non-empty regular file")

    checks = {}
    for issue, description in ISSUES.items():
        check = {"description": description, "status": "operator-live-pending"}
        if issue in evidence:
            try:
                report, raw = read_object(evidence[issue])
                require(report, "empty evidence report")
                check.update(status="evidence-supplied-unverified", sha256=hashlib.sha256(raw).hexdigest())
            except Finding as exc:
                errors.append(f"{issue} evidence: {exc}")
        checks[issue] = check

    return {
        "schema": SCHEMA,
        "release": "v0.12.0",
        "offline_ok": not errors,
        "errors": errors,
        "chain_ids": list(records),
        "addresses": shared,
        "core_contracts": CORE,
        "sdk": sdk,
        "required_files": REQUIRED,
        "operator_checks": checks,
    }


def output_path(path, root, evidence):
    # Check before resolving, including dangling links and linked directories.
    if any(part.is_symlink() for part in (path, *path.parents)) or not path.parent.is_dir():
        raise ValueError
    path = path.resolve()
    inputs = [root / name for name in (*RECORDS.values(), LOCK, PACKAGE, *REQUIRED)]
    inputs.extend(evidence.values())
    inputs.append(Path(__file__))
    if any(path == item.resolve() for item in inputs):
        raise ValueError
    if path.exists():
        if not path.is_file() or path.stat().st_nlink != 1:
            raise ValueError
        # Allow rerunning into our own report, never overwrite unrelated files.
        previous, _ = read_object(path)
        if previous.get("schema") != SCHEMA:
            raise ValueError
    return path


def write_report(path, report):
    temporary = None
    try:
        with tempfile.NamedTemporaryFile(mode="w", encoding="utf-8", dir=path.parent, delete=False) as stream:
            temporary = Path(stream.name)
            json.dump(report, stream, indent=2, sort_keys=True, allow_nan=False)
            stream.write("\n")
        os.replace(temporary, path)
        temporary = None
    finally:
        if temporary is not None:
            temporary.unlink(missing_ok=True)


def summarize(report):
    stream = sys.stdout if report["offline_ok"] else sys.stderr
    status = "PASS" if report["offline_ok"] else "FAIL"
    print(f"{report['release']} offline checks {status}", file=stream)
    for error in report["errors"]:
        print(error, file=stream)
    if report["addresses"]:
        print("Tier 1 Sepolia: 4 chains share 6 CREATE2 addresses", file=stream)
    if report["sdk"]:
        print(f"SDK {report['sdk']['version']}: build and test scripts present, 0 forbidden fields", file=stream)
    for issue, item in report["operator_checks"].items():
        print(f"{issue} {item['description']}: {item['status']}", file=stream)


class Parser(argparse.ArgumentParser):
    def error(self, message):
        raise ValueError


def main(argv=None):
    parser = Parser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--root", "--repo-root", default=str(ROOT), help="repository root (default: script checkout)")
    parser.add_argument("--json-out", metavar="FILE", help="atomically create or update a readiness report")
    parser.add_argument("--evidence", action="append", default=[], metavar="ISSUE=FILE", help="local JSON report")
    try:
        args = parser.parse_args(argv)
        root = Path(args.root)
        if not args.root or not root.is_dir() or args.json_out == "":
            raise ValueError
        evidence = {}
        for spec in args.evidence:
            key, _, filename = spec.partition("=")
            issue = "#" + key.removeprefix("#")
            path = Path(filename)
            if issue not in ISSUES or issue in evidence or path.is_symlink() or not path.is_file():
                raise ValueError
            evidence[issue] = path
        output = output_path(Path(args.json_out), root, evidence) if args.json_out else None
    except (ValueError, OSError, RuntimeError, Finding):
        print("Invalid arguments, input path or unsafe output path. See --help.", file=sys.stderr)
        return 2

    report = verify(root, evidence)
    if output:
        try:
            write_report(output, report)
        except OSError:
            print("Cannot write readiness report.", file=sys.stderr)
            return 2
    summarize(report)
    return 0 if report["offline_ok"] else 1


if __name__ == "__main__":
    sys.exit(main())
