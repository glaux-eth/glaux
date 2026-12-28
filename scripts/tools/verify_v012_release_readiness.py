"""Check repository release inputs offline (v0.12.0+ frozen core). Exit 0 means only the offline gates passed.

By default the target release is read from the top versioned heading in
CHANGELOG.md (must be >= v0.12.0) and must match sdk/package.json. Pass
--release vX.Y.Z to assert a specific release tag (>= v0.12.0).
The chain records are bound to the deployed v0.12.0 candidate (k1). codehash.lock
is bound to the current build candidate (k2), which has no chain records yet.
Use --evidence 46=report.json (repeat for issues 3, 4, 46, 47 or 5) to inventory
local reports by SHA-256. Each must identify its issue (e.g. 46 or "46") and
the target release. Use --require-evidence to require all five reports.
The input limit is 4 MiB per file. Live outcomes remain unverified.
SDK scripts are checked for presence only.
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
from typing import NamedTuple

ROOT = Path(__file__).resolve().parents[2]
SCHEMA = "glaux-release-readiness/1"
RELEASE = "v0.12.0"
PROTECTED_DIRS = ("docs", "deploy", "sdk", "scripts", "src", ".github", "lib", "apps", "test")
CHAINS = {
    11155111: "ethereum-sepolia",
    421614: "arbitrum-sepolia",
    84532: "base-sepolia",
    11155420: "op-sepolia",
}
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
CHANGELOG = "CHANGELOG.md"
# The deployed v0.12.0 candidate, bound to deploy/chains.
MANIFEST = "deploy/glaux-k1-testnet-candidate.json"
# The candidate of the current build, bound to codehash.lock.
ACTIVE_MANIFEST = "deploy/glaux-k2-testnet-candidate.json"
MANIFEST_SCHEMA = "create2-dag-manifest/1"
SEMVER_RE = re.compile(r"[0-9]+\.[0-9]+\.[0-9]+(?:-[\w.-]+)?(?:\+[\w.-]+)?", re.ASCII)
CHANGELOG_HEADING_RE = re.compile(r"^## \[([^\]]+)\](?:\s|$)")
PINS = {"F": "P256_SOFT_HASH", "V": "SLH_VERIFIER_HASH", "C": "CHECKS_HASH", "R": "COLD_HASH"}
# checks_hash.contracts omits GlauxEntry. Freeze its template hashes from e42a6e3
# separately from the constructor-specific initcode and runtime in nick_dag.
ENTRY_TEMPLATE = {
    "runtime_keccak": "0x4bfd32739a578ff22e29670b076565bbbccd0f96e8d11503d7cd0fc63d0c7fbe",
    "initcode_keccak": "0xe2e75ea54bc57bad7809de07d3adff006324188867126f8a1fb8da0a485ceaf0",
}
NICK = "0x4e59b44847b379578588920ca78fbf26c0b4956c"
DEPENDENCIES = {"F": (), "V": (), "C": ("F", "V"), "R": ("F", "C"), "I": ("F", "R", "C"), "E": ("I",)}
# Frozen v0.12.0 candidate at 7550b4e. SHA-256 covers the raw calldata (salt || initcode).
RELEASE_PIN = {
    "F": {
        "address": "0xA8Aa7d6525aB427D1A4a51cE2a4b2ad7D97d6EF3",
        "runtime_codehash": "0x861fcab33b8882c3e9d109fdeaf29d2c8b62a06079561b1c0b106c1ce04575f4",
        "initcode_keccak": "0xefb84c361c4fae246070238bddd318903e0f473a390f5a70f672ec16631e5a9c",
        "salt": "0x83d22f6b5c5e9c371e2ca7c73bccdb546d8efd2a387853838f2675af6a98f045",
        "calldata_sha256": "f7b55887246f1db2c85ff1992dc89eb82d4d89bdb531a5c0ad5397581a685287",
    },
    "V": {
        "address": "0x8E54Ce06A80620061bf0c54251F5F888b800CAf9",
        "runtime_codehash": "0xe12f569992d5fe0c2c122e12f661ee1af45c14df882f3c4f37258f42b4207039",
        "initcode_keccak": "0x5dd33a37df505e72331e54c5802107c09b5c865840d23e89fcf3ec75cd8b228c",
        "salt": "0x1aa2b000491f5f1013239542b3ca591eccc590984e1d545669a326a54828e3b3",
        "calldata_sha256": "5aeed3c602e137c93f97082a7417daf31e1f8d602a060aa77dc3de923a3e9df0",
    },
    "C": {
        "address": "0xD09dfd9DAEF8A1c6b89b54c759351913917D3a2d",
        "runtime_codehash": "0xb08ebf8c79fb1ce79dd4013face5b96bc148674ab6a6b3a09df7d916bb5ec351",
        "initcode_keccak": "0x91ddf32f3f464e1e196d61c6e762f90722e65748327877f9a6942d52db1b45a9",
        "salt": "0x295d6e24f1790d815f06c198b8a1a2851ba66b0ccf9c390e5244fd4b730c1186",
        "calldata_sha256": "98dc9de0298c843aca4d6cfecb95ee7fb14d794013262daca4fa00ece7937ab6",
    },
    "R": {
        "address": "0x3b7A0Ba150d21F5081Ad382E325D26a9536882da",
        "runtime_codehash": "0x52d43c7c23cb019b86bef9188ba50fcb8cdc098f630e9a5214e6647b273a4cba",
        "initcode_keccak": "0xff4dae1eb45685c3ad91a17cf7adda15cb766d0597c14ac742d468620e1dfdc8",
        "salt": "0xe31bfa7a173b8318e6c1bbfd21575c530509ca82cb19f5cecef364ac3c706655",
        "calldata_sha256": "d863930b46a0f2c916796e5c1ad4f60a8c607b4598d49c384cce99d040dba581",
    },
    "I": {
        "address": "0x91cc8B13A3860F6b35DDb2E6860825E833b0dC06",
        "runtime_codehash": "0x7364195c6178a99525a138d906bbf7b0b4d26da643dd40de376b0a082d5193ad",
        "initcode_keccak": "0x9df921c0e38113402e3b4ddab15ba3aa39de892fe13f8c603e5d8e3bc82e9467",
        "salt": "0x002cb8d0084e0d49330ce00246cd1a4436188f30d1bad61877c317ef788bf201",
        "calldata_sha256": "717453b88417036c34bfe43e8dd4615a4b15520429db8f589f467a86751368af",
    },
    "E": {
        "address": "0x1338667649bBfb818ee6d9F938CF34C3f722b79f",
        "runtime_codehash": "0x21be2ac762724605878b58a633263d6a82656e4e6b310c70b08dd41fc37233a7",
        "initcode_keccak": "0x2e32595a298149dddcf64cae6cee197283bad96a17be83d4ce3394c46a0537e0",
        "salt": "0x7f11ddee9fc75786582c07bb58ed27dc6b005e362fb9f8433e9fc52c8503f66e",
        "calldata_sha256": "d9a23f4ae1d72d699923eba1281fd9ba05dbec880d3c07d60e398d50db448278",
    },
}
# Current v0.15.0 candidate. F, V and C are unchanged.
ACTIVE_PIN = RELEASE_PIN | {
    "R": {
        "address": "0x751d12235d348543E8e1E565653D6A9Af6487909",
        "runtime_codehash": "0x7b694b0b144a6b8bbc080f81fae2a5e00ee4f4e611aa87e96a3c75e8c85e51b0",
        "initcode_keccak": "0xa9d625bce0d376058bd2268c4bc8286908f94a6ae71a4f7b75466664c3f966ae",
        "salt": RELEASE_PIN["R"]["salt"],
        "calldata_sha256": "313d47cdc7082884da99c9f774d4156721b2058a5147c617e3e1c880b2a5edfd",
    },
    "I": {
        "address": "0x1F69833dbcf9B90e6aeE54c9a4544b5ec10F5e1d",
        "runtime_codehash": "0x13de6ed88fcab6a7e1d0c620eae419728a9bb8f97bc0abbc3c53bdb55df36297",
        "initcode_keccak": "0x1b1a2c612736cd0aaa9f16fbbb59d260018880488e56fef9255f62c22625973d",
        "salt": RELEASE_PIN["I"]["salt"],
        "calldata_sha256": "bf6aa4588fc897e3cbbc660879035adc8c067d79abcb682a7342c8bd87693ea8",
    },
    "E": {
        "address": "0x67c2fEEBa3FcB8754A837dD12aDd4F33497c886D",
        "runtime_codehash": "0x8063d9a0b48be023d57730935b921014e1aac7984ab0fcd0548ac55201fcbd5b",
        "initcode_keccak": "0xa6843b8bde61795888bc1341f456a0ab06c364ee547ab234010353ed3fd07e48",
        "salt": RELEASE_PIN["E"]["salt"],
        "calldata_sha256": "3802fea6b42105303450413b46d7bf9f92295985ee0729a8429fc35e76b0661c",
    },
}
REQUIRED = (
    MANIFEST,
    ACTIVE_MANIFEST,
    CHANGELOG,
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


class Candidate(NamedTuple):
    nodes: dict[str, dict]
    transactions: dict[int, dict[str, str]]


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


def parse_semver(version):
    if not (isinstance(version, str) and len(version) <= 128 and SEMVER_RE.fullmatch(version)):
        return None
    base = version.split("+", 1)[0]
    core, sep, _ = base.partition("-")
    parts = core.split(".")
    return int(parts[0]), int(parts[1]), int(parts[2]), bool(sep)


def at_least_baseline(version):
    parsed = parse_semver(version)
    if parsed is None:
        return False
    major, minor, patch, is_prerelease = parsed
    floor = parse_semver(RELEASE.removeprefix("v"))
    assert floor is not None
    core = (major, minor, patch)
    floor_core = floor[:3]
    if core != floor_core:
        return core > floor_core
    return not is_prerelease


def normalize_release(tag):
    if not isinstance(tag, str) or not tag.startswith("v"):
        raise ValueError
    version = tag.removeprefix("v")
    if not at_least_baseline(version):
        raise ValueError
    return tag


def read_bytes(path, limit_error):
    """Bound reads and keep paths and OS exceptions out of diagnostics."""
    try:
        require(path.is_file() and not path.is_symlink(), "expected a regular file")
        with path.open("rb") as stream:
            raw = stream.read(MAX_BYTES + 1)
        require(len(raw) <= MAX_BYTES, limit_error)
        return raw
    except OSError as exc:
        raise Finding("cannot read file") from exc


def read_object(path):
    """Bound reads and keep paths, parser exceptions and untrusted keys out of diagnostics."""
    raw = read_bytes(path, "JSON exceeds 4 MiB")
    try:
        data = json.loads(
            raw.decode("utf-8"),
            object_pairs_hook=unique_object,
            parse_constant=finite_number,
            parse_float=finite_number,
        )
    except (ValueError, RecursionError, OverflowError) as exc:
        raise Finding("invalid JSON") from exc
    require(isinstance(data, dict), "expected a JSON object")
    return data, raw


def read_changelog_release(path):
    raw = read_bytes(path, "file exceeds 4 MiB")
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise Finding("invalid UTF-8") from exc
    for line in text.splitlines():
        match = CHANGELOG_HEADING_RE.match(line)
        if not match:
            continue
        heading = match.group(1)
        if heading.casefold() == "unreleased":
            continue
        require(parse_semver(heading) is not None, "invalid release heading")
        require(at_least_baseline(heading), f"latest release must be at least {RELEASE}")
        return f"v{heading}"
    raise Finding("missing release heading")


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
    require(record["manifest_schema"] == MANIFEST_SCHEMA, "unexpected manifest_schema")
    require(record["canonical"] is False, "expected pre-canonical deployment")
    for field, size in (("addresses", 20), ("verified_codehashes", 32), ("tx_hashes", 32)):
        values = record[field]
        require(isinstance(values, dict) and values.keys() <= CORE.keys(), f"invalid {field} roles")
        if field == "tx_hashes":
            # Only OP recorded both verifiers in this broadcast.
            required = CORE.keys() if chain == 11155420 else {"C", "R", "I", "E"}
            require(values, "empty tx_hashes")
            require(required <= values.keys(), "incomplete tx_hashes")
        else:
            require(values.keys() == CORE.keys(), f"incomplete {field}")
        for role, value in values.items():
            require(nonzero_hex(value, size), f"invalid {field}.{role}")
    addresses = record["addresses"]
    require(len({addr.lower() for addr in addresses.values()}) == len(CORE), "duplicate core address")


def object_field(obj, key):
    value = obj.get(key)
    require(isinstance(value, dict), f"expected {key} object")
    return value


def by_role(items, label):
    require(isinstance(items, list) and len(items) == len(CORE), f"invalid {label}")
    roles = {}
    for item in items:
        require(isinstance(item, dict), f"invalid {label} item")
        role = item.get("role")
        if role == "Entry":
            role = "E"
        require(isinstance(role, str) and role in CORE and role not in roles, f"invalid {label} roles")
        require(item.get("contract") == CORE[role], f"wrong {label} contract for {role}")
        require(nonzero_hex(item.get("address"), 20), f"invalid {label} address for {role}")
        require(nonzero_hex(item.get("runtime_codehash"), 32), f"invalid {label} runtime_codehash for {role}")
        roles[role] = item
    return roles


def check_steps(steps, nodes, label):
    indexed = by_role(steps, label)
    for role, step in indexed.items():
        node = nodes[role]
        require(step["address"].lower() == node["address"].lower(), f"{label} address differs from DAG for {role}")
        require(step["runtime_codehash"] == node["runtime_codehash"], f"{label} runtime differs from DAG for {role}")
    return indexed


def check_pins(checks, pins, nodes):
    contracts = object_field(checks, "contracts")
    require(set(contracts) == set(CORE.values()) - {"GlauxEntry"}, "unexpected checks_hash.contracts")
    for name in contracts:
        template = object_field(contracts, name)
        for field in ("runtime_keccak", "initcode_keccak"):
            require(nonzero_hex(template.get(field), 32), f"invalid {name}.{field}")
    addresses = object_field(checks, "addresses")
    values = object_field(checks, "pins")
    require(addresses.keys() == PINS.keys(), "unexpected checks_hash.addresses")
    require(pins.keys() == values.keys() == set(PINS.values()), "unexpected manifest pins")
    for role, key in PINS.items():
        node = nodes[role]
        address = addresses.get(role)
        require(
            nonzero_hex(address, 20) and address.lower() == node["address"].lower(), f"wrong checks_hash address {role}"
        )
        require(values.get(key) == node["runtime_codehash"], f"checks_hash.pins.{key} differs from DAG")
        require(object_field(pins, key).get("value") == node["runtime_codehash"], f"pins.{key} differs from DAG")
        template = contracts[CORE[role]]
        # F/V are deployed as built. C/R have immutable addresses patched in.
        field = "runtime_keccak" if role in ("F", "V") else "materialized_runtime_keccak"
        require(template.get(field) == node["runtime_codehash"], f"{CORE[role]}.{field} differs from DAG")
        if role in ("F", "V"):
            require(
                template.get("initcode_keccak") == node["initcode_keccak"], f"{CORE[role]} initcode differs from DAG"
            )
    # I/E have no materialized pin in checks_hash. Their deployed hashes are in the DAG.
    return contracts


def is_nick(value):
    return isinstance(value, str) and value.lower() == NICK


def check_deployment(role, node, step, nodes, pin):
    # Address, runtime and initcode have already been matched across both representations.
    require(node["address"].lower() == pin["address"].lower(), f"{role} address differs from release pin")
    for field in ("runtime_codehash", "initcode_keccak"):
        require(node[field] == pin[field], f"{role} {field} differs from release pin")
    require(node.get("salt") == step.get("salt") == pin["salt"], f"{role} salt differs from release pin")
    require(is_nick(step.get("to")), f"wrong steps recipient for {role}")
    args = [nodes[dep]["address"] for dep in DEPENDENCIES[role]]
    require(node.get("args") == step.get("constructor_args") == args, f"wrong constructor arguments for {role}")

    calldata = step.get("calldata")
    require(
        isinstance(calldata, str) and len(calldata) % 2 == 0 and re.fullmatch("0x[0-9a-fA-F]+", calldata),
        f"invalid calldata for {role}",
    )
    digest = hashlib.sha256(bytes.fromhex(calldata[2:])).hexdigest()
    require(digest == pin["calldata_sha256"], f"{role} calldata differs from release pin")


def check_candidate(manifest, pins):
    """Check a candidate against its pins. Return its DAG nodes and build templates."""
    require(manifest.get("schema") == MANIFEST_SCHEMA, "unexpected manifest schema")
    require(manifest.get("canonical") is False, "expected pre-canonical deployment")
    require(manifest.get("deployable") is True, "expected deployable candidate")
    require(is_nick(manifest.get("deployer")), "wrong manifest deployer")
    dag = object_field(manifest, "nick_dag")
    require(is_nick(dag.get("deployer")), "wrong nick_dag deployer")
    nodes = by_role(dag.get("nodes"), "nick_dag.nodes")
    steps = check_steps(manifest.get("steps"), nodes, "steps")
    addresses = object_field(manifest, "addresses")
    require(addresses.keys() == (CORE.keys() - {"E"}) | {"Entry"}, "unexpected manifest addresses")
    for role, node in nodes.items():
        address = addresses.get("Entry" if role == "E" else role)
        require(nonzero_hex(address, 20) and address.lower() == node["address"].lower(), f"wrong address for {role}")
        require(nonzero_hex(node.get("initcode_keccak"), 32), f"invalid DAG initcode for {role}")
        require(
            steps[role].get("initcode_keccak") == node["initcode_keccak"], f"steps initcode differs from DAG for {role}"
        )
        check_deployment(role, node, steps[role], nodes, pins[role])

    checks = object_field(manifest, "checks_hash")
    require(type(checks.get("version")) is int and checks["version"] == 2, "wrong checks_hash version")
    require(checks.get("mode") == "pre-canonical", "wrong checks_hash mode")
    return nodes, check_pins(checks, object_field(manifest, "pins"), nodes)


def check_manifest(manifest):
    nodes, _ = check_candidate(manifest, RELEASE_PIN)
    chains = object_field(manifest, "chains")
    require(set(chains) == set(CHAINS.values()), "unexpected Tier 1 chains")
    transactions = {}
    seen = set()
    for chain, name in CHAINS.items():
        entry = object_field(chains, name)
        require(type(entry.get("chain_id")) is int and entry["chain_id"] == chain, f"wrong chain_id for {name}")
        require(is_nick(entry.get("nick")), f"wrong {name} deployer")
        steps = check_steps(entry.get("steps"), nodes, f"{name} steps")
        transactions[chain] = {}
        for role, step in steps.items():
            tx = step.get("tx_hash")
            require(nonzero_hex(tx, 32), f"invalid {name} tx_hash for {role}")
            require(tx.lower() not in seen, "duplicate manifest tx_hash")
            seen.add(tx.lower())
            transactions[chain][role] = tx
    return Candidate(nodes, transactions)


def bind_record(record, candidate):
    for role, node in candidate.nodes.items():
        require(record["addresses"][role].lower() == node["address"].lower(), f"addresses.{role} differs from manifest")
        require(
            record["verified_codehashes"][role] == node["runtime_codehash"],
            f"verified_codehashes.{role} differs from manifest",
        )
    transactions = candidate.transactions[record["chain_id"]]
    for role, tx in record["tx_hashes"].items():
        require(tx == transactions[role], f"tx_hashes.{role} differs from manifest")


def check_lock(lock, templates):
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
        if name in CORE.values():
            require(entry["canonical"] is False, f"expected {label}.canonical to be false")
        for field in ("runtime_keccak", "initcode_keccak"):
            require(nonzero_hex(entry[field], 32), f"invalid {label}.{field}")
            if name == "GlauxEntry":
                require(entry[field] == ENTRY_TEMPLATE[field], f"{label}.{field} differs from release pin")
            elif templates and name in templates:
                require(entry[field] == templates[name].get(field), f"{label}.{field} differs from manifest")
    for name in CORE.values():
        require(name in names, f"missing {name}")


def check_sdk(package, expected_release=RELEASE):
    require(package.get("name") == "@glaux-eth/sdk", "unexpected SDK package name")
    version = package.get("version")
    require(parse_semver(version) is not None, "invalid SDK version")
    if expected_release is not None:
        expected_version = expected_release.removeprefix("v")
        require(version == expected_version, f"SDK version must match release {expected_version}")
    publish = package.get("publishConfig")
    require(isinstance(publish, dict) and publish.get("access") == "public", "expected public publishConfig.access")
    require(publish.keys() <= {"access", "tag"}, "unexpected publishConfig key")
    if "tag" in publish:
        require(isinstance(publish["tag"], str) and publish["tag"].strip(), "invalid publishConfig.tag")
    require(package.get("private", False) is False and "unpublished" not in package, "private or unpublished SDK")
    scripts = package.get("scripts")
    require(isinstance(scripts, dict), "expected scripts object")
    for key in ("build", "test"):
        command = scripts.get(key)
        require(isinstance(command, str) and command.strip(), f"missing scripts.{key}")
    return {"version": version, "has_build_script": True, "has_test_script": True, "forbidden_fields": 0}


def check_evidence(issue, report, expected_release=RELEASE):
    require(report, "empty evidence report")
    require(report.get("schema") != SCHEMA, "readiness report is not evidence")
    number = issue.removeprefix("#")
    value = report.get("issue")
    require(value == number or (type(value) is int and value == int(number)), "wrong evidence issue")
    if expected_release is not None:
        require(report.get("release") == expected_release, "wrong evidence release")
    require(report.get("ok") is not False, "evidence reports failure")
    status = report.get("status")
    if isinstance(status, str):
        require(status.strip().lower() not in ("fail", "failed", "error", "pending"), "evidence reports failure")


def verify(root, evidence, require_evidence=False, target_release=None):
    errors = []
    changelog_release = None
    try:
        changelog_release = read_changelog_release(root / CHANGELOG)
    except Finding as exc:
        errors.append(f"{CHANGELOG}: {exc}")

    if target_release is not None:
        expected_release = target_release
        if changelog_release is not None and changelog_release != target_release:
            errors.append(f"{CHANGELOG}: latest release must match requested release")
    else:
        expected_release = changelog_release

    candidate = None
    try:
        manifest, _ = read_object(root / MANIFEST)
        candidate = check_manifest(manifest)
    except Finding as exc:
        errors.append(f"{MANIFEST}: {exc}")

    templates = None
    try:
        active, _ = read_object(root / ACTIVE_MANIFEST)
        _, templates = check_candidate(active, ACTIVE_PIN)
    except Finding as exc:
        errors.append(f"{ACTIVE_MANIFEST}: {exc}")

    records = {}
    for chain, filename in RECORDS.items():
        try:
            record, _ = read_object(root / filename)
            check_record(record, chain)
            records[chain] = record
            if candidate is not None:
                bind_record(record, candidate)
        except Finding as exc:
            errors.append(f"{filename}: {exc}")

    shared = {}
    if records:
        first = next(iter(records))
        for chain, record in records.items():
            for role in CORE:
                if record["addresses"][role].lower() != records[first]["addresses"][role].lower():
                    errors.append(f"{RECORDS[chain]}: addresses.{role} differs from {first}")
                if record["verified_codehashes"][role] != records[first]["verified_codehashes"][role]:
                    errors.append(f"{RECORDS[chain]}: verified_codehashes.{role} differs from {first}")
        if not errors:
            shared = records[first]["addresses"]

    sdk = None
    try:
        lock, _ = read_object(root / LOCK)
        check_lock(lock, templates)
    except Finding as exc:
        errors.append(f"{LOCK}: {exc}")
    try:
        package, _ = read_object(root / PACKAGE)
        sdk = check_sdk(package, expected_release=expected_release)
    except Finding as exc:
        errors.append(f"{PACKAGE}: {exc}")

    for filename in REQUIRED:
        if filename in (MANIFEST, ACTIVE_MANIFEST, CHANGELOG):
            continue  # Already read and validated above.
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
                check_evidence(issue, report, expected_release=expected_release)
                check.update(status="evidence-supplied-unverified", sha256=hashlib.sha256(raw).hexdigest())
            except Finding as exc:
                errors.append(f"{issue} evidence: {exc}")
        elif require_evidence:
            errors.append(f"{issue} evidence: missing required report")
        checks[issue] = check

    return {
        "schema": SCHEMA,
        "release": expected_release if expected_release is not None else RELEASE,
        "offline_ok": not errors,
        "errors": errors,
        "chain_ids": list(records),
        "addresses": shared,
        "core_contracts": CORE,
        "sdk": sdk,
        "required_files": REQUIRED,
        "operator_checks": checks,
    }


def identity(path):
    info = path.stat()
    return info.st_dev, info.st_ino


def folded(path):
    return Path(str(path).casefold())


def checked_path(path, root, inputs):
    # Resolve the existing parent (including macOS /tmp), never follow a leaf link.
    if path.is_symlink() or not path.parent.is_dir():
        raise ValueError
    parent = path.parent.resolve(strict=True)
    target = parent / path.name
    ancestors = {identity(directory) for directory in (parent, *parent.parents)}
    for name in PROTECTED_DIRS:
        protected = root / name
        if (
            folded(target).is_relative_to(folded(protected.resolve()))
            or folded(os.path.abspath(path)).is_relative_to(folded(os.path.abspath(protected)))
            or (protected.is_dir() and identity(protected) in ancestors)
        ):
            raise ValueError

    for item in inputs:
        if folded(target) == folded(item.resolve()):
            raise ValueError
        # A missing leaf has no inode. Compare its parent and case-folded name too.
        if target.name.casefold() == item.name.casefold() and item.parent.is_dir() and parent.samefile(item.parent):
            raise ValueError
    if target.exists() and any(item.exists() and target.samefile(item) for item in inputs):
        raise ValueError
    return target


def gate_inputs(root):
    return [root / name for name in (*RECORDS.values(), LOCK, PACKAGE, *REQUIRED)] + [Path(__file__)]


def output_path(path, root, evidence):
    target = checked_path(path, root, [*gate_inputs(root), *evidence.values()])
    if target.exists():
        if not target.is_file() or target.stat().st_nlink != 1:
            raise ValueError
        # Allow rerunning into our own report, never overwrite unrelated files.
        previous, _ = read_object(target)
        if previous.get("schema") != SCHEMA:
            raise ValueError
    return target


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
    parser.add_argument("--release", metavar="TAG", help="expected release tag >= v0.12.0 (default: CHANGELOG.md)")
    parser.add_argument("--json-out", metavar="FILE", help="atomically create or update a readiness report")
    parser.add_argument("--evidence", action="append", default=[], metavar="ISSUE=FILE", help="local JSON report")
    parser.add_argument("--require-evidence", action="store_true", help="require reports for all five issues")
    try:
        args = parser.parse_args(argv)
        root = Path(args.root)
        if not args.root or not root.is_dir() or args.json_out == "":
            raise ValueError
        target_release = normalize_release(args.release) if args.release is not None else None
        evidence = {}
        seen = set()
        for spec in args.evidence:
            key, _, filename = spec.partition("=")
            issue = "#" + key.removeprefix("#")
            path = Path(filename)
            if issue not in ISSUES or issue in evidence or not path.is_file():
                raise ValueError
            path = checked_path(path, root, gate_inputs(root))
            file_id = identity(path)
            if file_id in seen:
                raise ValueError
            seen.add(file_id)
            evidence[issue] = path
        output = output_path(Path(args.json_out), root, evidence) if args.json_out else None
    except (ValueError, OSError, RuntimeError, Finding):
        print("Invalid arguments, input path or unsafe output path. See --help.", file=sys.stderr)
        return 2

    report = verify(root, evidence, args.require_evidence, target_release=target_release)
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
