"""Offline release gate tests. Only temporary copies of the release inputs are mutated."""

import hashlib
import io
import json
import os
import shutil
import subprocess
import sys
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path

import pytest

from scripts.tools import verify_v012_release_readiness as gate

ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / "scripts/tools/verify_v012_release_readiness.py"
CHAINS = (11155111, 421614, 84532, 11155420)
RECORDS = [f"deploy/chains/{chain}.json" for chain in CHAINS]
LOCK = "codehash.lock"
PACKAGE = "sdk/package.json"
CHANGELOG = "CHANGELOG.md"
MANIFEST = "deploy/glaux-k1-testnet-candidate.json"
ACTIVE_MANIFEST = "deploy/glaux-k2-testnet-candidate.json"
PROTECTED = ("docs", "deploy", "sdk", "scripts", "src", ".github", "lib", "apps", "test")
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
CONTRACTS = {"P256Verifier", "GlauxSlhVerifier", "GlauxChecks", "GlauxCold", "GlauxAccount", "GlauxEntry"}


def read(path):
    return json.loads(path.read_bytes())


def latest_changelog_version(path):
    for line in path.read_text(encoding="utf-8").splitlines():
        if line.startswith("## [") and "]" in line:
            heading = line[4 : line.index("]")]
            if heading.lower() != "unreleased":
                return heading
    raise AssertionError("missing versioned heading in CHANGELOG.md")


EXPECTED_VERSION = latest_changelog_version(ROOT / CHANGELOG)
EXPECTED_RELEASE = f"v{EXPECTED_VERSION}"


def write(path, data):
    path.write_text(json.dumps(data), encoding="utf-8")


@pytest.fixture
def repo(tmp_path):
    root = tmp_path.resolve() / "repo"
    for name in (*RECORDS, LOCK, PACKAGE, *REQUIRED):
        (root / name).parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(ROOT / name, root / name)
    return root


def run(*args):
    argv = list(map(str, args))
    with redirect_stdout(io.StringIO()) as stdout, redirect_stderr(io.StringIO()) as stderr:
        status = gate.main(argv)
    return subprocess.CompletedProcess(argv, status, stdout.getvalue(), stderr.getvalue())


def failure(repo, source, message, *args):
    output = repo / "out.json"
    result = run("--root", repo, "--json-out", output, *args)
    assert result.returncode == 1, result
    assert "FAIL" in result.stderr
    report = read(output)
    assert report["offline_ok"] is False
    expected = f"{source}: {message}"
    assert expected in report["errors"]
    assert expected in result.stderr.splitlines()
    return result, report


def invalid_cli(*args):
    result = run(*args)
    assert result.returncode == 2, result
    assert result.stderr == "Invalid arguments, input path or unsafe output path. See --help.\n"


def test_checkout_passes_from_any_directory(tmp_path):
    output = tmp_path.resolve() / "report.json"
    # Isolated Python without site-packages exercises the standalone stdlib-only CLI.
    result = subprocess.run(
        [sys.executable, "-I", "-S", "-B", str(SCRIPT), "--json-out", output],
        cwd=tmp_path,
        capture_output=True,
        text=True,
        check=False,
    )
    assert result.returncode == 0, result.stderr
    assert "PASS" in result.stdout and EXPECTED_RELEASE in result.stdout
    report = read(output)
    assert report["release"] == EXPECTED_RELEASE
    assert report["offline_ok"] is True and report["errors"] == []
    assert set(report["chain_ids"]) == set(CHAINS)
    assert report["addresses"] == read(ROOT / RECORDS[0])["addresses"]
    assert set(report["core_contracts"].values()) == CONTRACTS
    sdk = report["sdk"]
    package = read(ROOT / PACKAGE)
    assert sdk["version"] == package["version"] == EXPECTED_VERSION
    assert sdk["has_build_script"] is True and sdk["has_test_script"] is True
    assert "scripts" not in sdk
    assert set(report["required_files"]) == set(REQUIRED)
    assert sdk["forbidden_fields"] == 0
    assert set(report["operator_checks"]) == {"#3", "#4", "#46", "#47", "#5"}
    for issue, check in report["operator_checks"].items():
        assert check["status"] == "operator-live-pending"
        assert issue in result.stdout
    assert result.stdout.count("operator-live-pending") == 5


def test_no_output_option_prints_summary(repo):
    result = run("--root", repo)
    assert result.returncode == 0 and not result.stderr
    assert read(repo / PACKAGE)["version"] in result.stdout
    assert "build" in result.stdout and "test" in result.stdout


@pytest.mark.parametrize("role", "FVCRIE")
def test_mismatched_address(repo, role):
    path = repo / RECORDS[2]
    record = read(path)
    record["addresses"][role] = "0x" + "12" * 20
    write(path, record)
    _, report = failure(repo, RECORDS[2], f"addresses.{role} differs from {CHAINS[0]}")
    assert not report["addresses"]


def test_case_only_address_changes_pass(repo):
    path = repo / RECORDS[0]
    record = read(path)
    record["addresses"] = {role: addr.lower() for role, addr in record["addresses"].items()}
    write(path, record)
    assert run("--root", repo).returncode == 0


@pytest.mark.parametrize("role", "FVCRIE")
def test_mismatched_verified_codehash(repo, role):
    path = repo / RECORDS[2]
    record = read(path)
    record["verified_codehashes"][role] = "0x" + "ab" * 32
    write(path, record)
    _, report = failure(repo, RECORDS[2], f"verified_codehashes.{role} differs from {CHAINS[0]}")
    assert f"{RECORDS[2]}: verified_codehashes.{role} differs from manifest" in report["errors"]
    assert not report["addresses"]


@pytest.mark.parametrize("field,size", [("addresses", 20), ("verified_codehashes", 32)])
@pytest.mark.parametrize("role", "FVCRIE")
def test_wrong_on_all_chains_still_fails_manifest_binding(repo, field, size, role):
    for filename in RECORDS:
        record = read(repo / filename)
        record[field][role] = "0x" + "ab" * size
        write(repo / filename, record)
    message = f"{field}.{role} differs from manifest"
    _, report = failure(repo, RECORDS[0], message)
    assert report["errors"] == [f"{filename}: {message}" for filename in RECORDS]
    assert not report["addresses"]


@pytest.mark.parametrize("filename", RECORDS)
def test_swapped_transactions(repo, filename):
    record = read(repo / filename)
    hashes = record["tx_hashes"]
    hashes["C"], hashes["E"] = hashes["E"], hashes["C"]
    write(repo / filename, record)
    failure(repo, filename, "tx_hashes.C differs from manifest")


def test_wrong_chain_transaction(repo):
    record = read(repo / RECORDS[0])
    record["tx_hashes"]["E"] = read(repo / RECORDS[1])["tx_hashes"]["E"]
    write(repo / RECORDS[0], record)
    failure(repo, RECORDS[0], "tx_hashes.E differs from manifest")


@pytest.mark.parametrize(
    "field,record_field,size",
    [("address", "addresses", 20), ("runtime_codehash", "verified_codehashes", 32)],
)
def test_consistent_entry_forgery(repo, field, record_field, size):
    forged = "0x" + "12" * size
    manifest = read(repo / MANIFEST)
    if field == "address":
        manifest["addresses"]["Entry"] = forged
    manifest["nick_dag"]["nodes"][5][field] = forged
    manifest["steps"][5][field] = forged
    for chain in manifest["chains"].values():
        chain["steps"][5][field] = forged
    write(repo / MANIFEST, manifest)
    for filename in RECORDS:
        record = read(repo / filename)
        record[record_field]["E"] = forged
        write(repo / filename, record)
    failure(repo, MANIFEST, f"E {field} differs from release pin")


@pytest.mark.parametrize("filename", [MANIFEST, ACTIVE_MANIFEST])
@pytest.mark.parametrize("index,role", list(enumerate("FVCRIE")))
def test_one_byte_calldata_change(repo, filename, index, role):
    manifest = read(repo / filename)
    step = manifest["steps"][index]
    data = bytearray.fromhex(step["calldata"][2:])
    data[-1] ^= 1
    step["calldata"] = "0x" + data.hex()
    write(repo / filename, manifest)
    failure(repo, filename, f"{role} calldata differs from release pin")


@pytest.mark.parametrize(
    "node_field,step_field,value,error",
    [
        ("salt", "salt", "0x" + "12" * 32, "E salt differs from release pin"),
        ("initcode_keccak", "initcode_keccak", "0x" + "12" * 32, "E initcode_keccak differs from release pin"),
        ("args", "constructor_args", ["0x" + "12" * 20], "wrong constructor arguments for E"),
    ],
)
def test_matching_node_and_step_cannot_override_release(repo, node_field, step_field, value, error):
    manifest = read(repo / MANIFEST)
    manifest["nick_dag"]["nodes"][5][node_field] = manifest["steps"][5][step_field] = value
    write(repo / MANIFEST, manifest)
    failure(repo, MANIFEST, error)


@pytest.mark.parametrize(
    "keys,value,error",
    [
        (("schema",), "other", "unexpected manifest schema"),
        (("canonical",), True, "expected pre-canonical deployment"),
        (("deployable",), False, "expected deployable candidate"),
        (("deployer",), "0x" + "12" * 20, "wrong manifest deployer"),
        (("addresses",), {}, "unexpected manifest addresses"),
        (("addresses", "Entry"), "0x" + "12" * 20, "wrong address for E"),
        (("nick_dag",), [], "expected nick_dag object"),
        (("nick_dag", "deployer"), "0x" + "12" * 20, "wrong nick_dag deployer"),
        (("nick_dag", "nodes"), [], "invalid nick_dag.nodes"),
        (("nick_dag", "nodes", 1, "role"), "F", "invalid nick_dag.nodes roles"),
        (("nick_dag", "nodes", 0, "address"), "0x" + "12" * 20, "steps address differs from DAG for F"),
        (("nick_dag", "nodes", 5, "runtime_codehash"), "0x" + "12" * 32, "steps runtime differs from DAG for E"),
        (("nick_dag", "nodes", 1, "initcode_keccak"), None, "invalid DAG initcode for V"),
        (("nick_dag", "nodes", 2, "salt"), "0x" + "12" * 32, "C salt differs from release pin"),
        (("nick_dag", "nodes", 2, "args"), [], "wrong constructor arguments for C"),
        (("steps", 2, "initcode_keccak"), "0x" + "12" * 32, "steps initcode differs from DAG for C"),
        (("steps", 3, "salt"), "0x" + "12" * 32, "R salt differs from release pin"),
        (("steps", 4, "to"), "0x" + "12" * 20, "wrong steps recipient for I"),
        (("steps", 5, "constructor_args"), [], "wrong constructor arguments for E"),
        (("steps", 5, "calldata"), None, "invalid calldata for E"),
        (("steps", 5, "calldata"), "0xabc", "invalid calldata for E"),
        (("steps", 5, "calldata"), "0xgg", "invalid calldata for E"),
        (("chains",), {}, "unexpected Tier 1 chains"),
        (("chains", "base-sepolia", "nick"), "0x" + "12" * 20, "wrong base-sepolia deployer"),
        (
            ("chains", "base-sepolia", "steps", 5, "tx_hash"),
            read(ROOT / MANIFEST)["chains"]["ethereum-sepolia"]["steps"][0]["tx_hash"],
            "duplicate manifest tx_hash",
        ),
        (("chains", "base-sepolia", "chain_id"), 421614, "wrong chain_id for base-sepolia"),
        (("chains", "base-sepolia", "chain_id"), 84532.0, "wrong chain_id for base-sepolia"),
        (("chains", "base-sepolia", "steps"), [], "invalid base-sepolia steps"),
        (("chains", "base-sepolia", "steps", 5, "tx_hash"), None, "invalid base-sepolia tx_hash for E"),
        (
            ("chains", "base-sepolia", "steps", 3, "address"),
            "0x" + "12" * 20,
            "base-sepolia steps address differs from DAG for R",
        ),
        (
            ("chains", "base-sepolia", "steps", 4, "runtime_codehash"),
            "0x" + "12" * 32,
            "base-sepolia steps runtime differs from DAG for I",
        ),
        (("checks_hash", "contracts"), {}, "unexpected checks_hash.contracts"),
        (("checks_hash", "version"), 2.0, "wrong checks_hash version"),
        (("checks_hash", "mode"), "canonical", "wrong checks_hash mode"),
        (("checks_hash", "addresses"), {}, "unexpected checks_hash.addresses"),
        (("checks_hash", "addresses", "R"), "0x" + "12" * 20, "wrong checks_hash address R"),
        (("pins",), {}, "unexpected manifest pins"),
        (("checks_hash", "pins"), {}, "unexpected manifest pins"),
        (
            ("checks_hash", "contracts", "P256Verifier", "initcode_keccak"),
            "0x" + "12" * 32,
            "P256Verifier initcode differs from DAG",
        ),
        (
            ("checks_hash", "contracts", "GlauxSlhVerifier", "initcode_keccak"),
            "0x" + "12" * 32,
            "GlauxSlhVerifier initcode differs from DAG",
        ),
        (("checks_hash", "contracts", "GlauxAccount", "runtime_keccak"), None, "invalid GlauxAccount.runtime_keccak"),
        (
            ("checks_hash", "contracts", "GlauxCold", "materialized_runtime_keccak"),
            "0x" + "12" * 32,
            "GlauxCold.materialized_runtime_keccak differs from DAG",
        ),
        (("checks_hash", "pins", "CHECKS_HASH"), "0x" + "12" * 32, "checks_hash.pins.CHECKS_HASH differs from DAG"),
        (("pins", "COLD_HASH", "value"), "0x" + "12" * 32, "pins.COLD_HASH differs from DAG"),
    ],
)
def test_corrupt_manifest(repo, keys, value, error):
    manifest = read(repo / MANIFEST)
    obj = manifest
    for key in keys[:-1]:
        obj = obj[key]
    obj[keys[-1]] = value
    write(repo / MANIFEST, manifest)
    failure(repo, MANIFEST, error)


@pytest.mark.parametrize(
    "keys,value,error",
    [
        (("canonical",), True, "expected pre-canonical deployment"),
        (("nick_dag", "nodes", 3, "salt"), "0x" + "12" * 32, "R salt differs from release pin"),
        (("steps", 4, "calldata"), "0x" + "12" * 64, "I calldata differs from release pin"),
        (("steps", 5, "calldata"), "0xabc", "invalid calldata for E"),
        (("steps", 2, "calldata"), "0x" + "12" * 64, "C calldata differs from release pin"),
        (("checks_hash",), None, "expected checks_hash object"),
        (("checks_hash", "pins", "COLD_HASH"), "0x" + "12" * 32, "checks_hash.pins.COLD_HASH differs from DAG"),
    ],
)
def test_corrupt_active_manifest(repo, keys, value, error):
    manifest = read(repo / ACTIVE_MANIFEST)
    obj = manifest
    for key in keys[:-1]:
        obj = obj[key]
    obj[keys[-1]] = value
    write(repo / ACTIVE_MANIFEST, manifest)
    _, report = failure(repo, ACTIVE_MANIFEST, error)
    assert report["errors"] == [f"{ACTIVE_MANIFEST}: {error}"]


@pytest.mark.parametrize("index,role", [(3, "R"), (4, "I"), (5, "E")])
@pytest.mark.parametrize("field,size", [("address", 20), ("runtime_codehash", 32), ("initcode_keccak", 32)])
def test_active_manifest_cannot_override_its_pins(repo, index, role, field, size):
    manifest = read(repo / ACTIVE_MANIFEST)
    forged = "0x" + "12" * size
    if field == "address":
        manifest["addresses"]["Entry" if role == "E" else role] = forged
    manifest["nick_dag"]["nodes"][index][field] = manifest["steps"][index][field] = forged
    write(repo / ACTIVE_MANIFEST, manifest)
    failure(repo, ACTIVE_MANIFEST, f"{role} {field} differs from release pin")


def test_deployed_candidate_cannot_stand_in_for_the_active_one(repo):
    shutil.copyfile(repo / MANIFEST, repo / ACTIVE_MANIFEST)
    failure(repo, ACTIVE_MANIFEST, "R address differs from release pin")


@pytest.mark.parametrize("filename", [*RECORDS, LOCK, PACKAGE, *REQUIRED])
def test_missing_required_input(repo, filename):
    (repo / filename).unlink()
    regular_file_input = filename in (*RECORDS, LOCK, PACKAGE, MANIFEST, ACTIVE_MANIFEST, CHANGELOG)
    failure(repo, filename, "expected a regular file" if regular_file_input else "expected a non-empty regular file")


@pytest.mark.parametrize("filename", [RECORDS[1], LOCK, PACKAGE, MANIFEST, ACTIVE_MANIFEST])
@pytest.mark.parametrize("bad", [b"{", b"\xff", b"[]", b"\xef\xbb\xbf"])
def test_invalid_json(repo, filename, bad):
    path = repo / filename
    if bad == b"\xef\xbb\xbf":
        bad += path.read_bytes()
    path.write_bytes(bad)
    failure(repo, filename, "expected a JSON object" if bad == b"[]" else "invalid JSON")


@pytest.mark.parametrize("filename,key", [(RECORDS[1], "chain_id"), (LOCK, "version"), (MANIFEST, "step")])
@pytest.mark.parametrize("bad", ["NaN", "Infinity", "-Infinity", "1e9999"])
def test_non_finite_number(repo, filename, key, bad):
    path = repo / filename
    data = read(path)
    obj = data["steps"][0] if filename == MANIFEST else data
    assert type(obj[key]) is int
    obj[key] = bad
    path.write_text(json.dumps(data).replace(json.dumps(bad), bad, 1))
    failure(repo, filename, "non-finite JSON number")


@pytest.mark.parametrize("filename,key", [(RECORDS[0], "F"), (LOCK, "name"), (PACKAGE, "build"), (MANIFEST, "tx_hash")])
def test_duplicate_nested_key_even_if_last_value_would_pass(repo, filename, key):
    path = repo / filename
    text = path.read_text()
    path.write_text(text.replace(f'"{key}":', f'"{key}": null, "{key}":', 1))
    failure(repo, filename, "duplicate JSON key")


@pytest.mark.parametrize(
    "change,error",
    [
        ({"chain_id": 421614}, "wrong chain_id"),
        ({"chain_id": 11155111.0}, "wrong chain_id"),
        ({"canonical": 0}, "expected pre-canonical deployment"),
        ({"manifest_schema": "other"}, "unexpected manifest_schema"),
        ({"tx_hashes": {"X": "0x" + "aa" * 32}}, "invalid tx_hashes roles"),
        ({"tx_hashes": {}}, "empty tx_hashes"),
        ({"tx_hashes": {"E": "0x" + "aa" * 32}}, "incomplete tx_hashes"),
        ({"verified_codehashes": {}}, "incomplete verified_codehashes"),
        ({"addresses": None}, "invalid addresses roles"),
    ],
)
def test_record_schema(repo, change, error):
    path = repo / RECORDS[0]
    write(path, read(path) | change)
    failure(repo, RECORDS[0], error)


@pytest.mark.parametrize("bad", ["missing", "extra", "duplicate", "0x" + "00" * 20, "0x1234", "0x" + "gg" * 20, None])
def test_equal_but_invalid_addresses(repo, bad):
    for filename in RECORDS:
        record = read(repo / filename)
        addresses = record["addresses"]
        if bad == "missing":
            del addresses["C"]
        elif bad == "extra":
            addresses["X"] = "0x" + "ab" * 20
        else:
            addresses["C"] = addresses["R"].lower() if bad == "duplicate" else bad
        write(repo / filename, record)
    errors = {
        "missing": "incomplete addresses",
        "extra": "invalid addresses roles",
        "duplicate": "duplicate core address",
    }
    failure(repo, RECORDS[0], errors.get(bad, "invalid addresses.C"))


@pytest.mark.parametrize("name", sorted(CONTRACTS))
def test_each_core_contract_required(repo, name):
    lock = read(repo / LOCK)
    lock["contracts"] = [c for c in lock["contracts"] if c["name"] != name]
    write(repo / LOCK, lock)
    failure(repo, LOCK, f"missing {name}")


@pytest.mark.parametrize("field", ["runtime_keccak", "initcode_keccak"])
@pytest.mark.parametrize("value", ["", None, "01" * 32, "0x" + "00" * 32, "0x" + "ff" * 31, "0x" + "xz" * 32])
def test_lock_hashes(repo, field, value):
    lock = read(repo / LOCK)
    next(c for c in lock["contracts"] if c["name"] == "GlauxAccount")[field] = value
    write(repo / LOCK, lock)
    failure(repo, LOCK, f"invalid GlauxAccount.{field}")


@pytest.mark.parametrize("name", sorted(CONTRACTS))
@pytest.mark.parametrize("field", ["runtime_keccak", "initcode_keccak"])
def test_tampered_lock_template(repo, name, field):
    lock = read(repo / LOCK)
    next(c for c in lock["contracts"] if c["name"] == name)[field] = "0x" + "aa" * 32
    write(repo / LOCK, lock)
    source = "release pin" if name == "GlauxEntry" else "manifest"
    failure(repo, LOCK, f"{name}.{field} differs from {source}")


@pytest.mark.parametrize("field", ["runtime_keccak", "initcode_keccak"])
def test_entry_template_checked_even_with_invalid_manifest(repo, field):
    (repo / MANIFEST).write_bytes(b"{")
    lock = read(repo / LOCK)
    next(c for c in lock["contracts"] if c["name"] == "GlauxEntry")[field] = "0x" + "aa" * 32
    write(repo / LOCK, lock)
    _, report = failure(repo, LOCK, f"GlauxEntry.{field} differs from release pin")
    assert f"{MANIFEST}: invalid JSON" in report["errors"]


@pytest.mark.parametrize("name", sorted(CONTRACTS))
def test_canonical_core_lock_rejected(repo, name):
    lock = read(repo / LOCK)
    next(c for c in lock["contracts"] if c["name"] == name)["canonical"] = True
    write(repo / LOCK, lock)
    failure(repo, LOCK, f"expected {name}.canonical to be false")


def test_duplicate_contract(repo):
    lock = read(repo / LOCK)
    lock["contracts"].append(next(c for c in lock["contracts"] if c["name"] == "GlauxCold"))
    write(repo / LOCK, lock)
    failure(repo, LOCK, "duplicate contract name")


@pytest.mark.parametrize(
    "change,error",
    [
        ({"solc": ""}, "invalid GlauxEntry.solc"),
        ({"via_ir": 1}, "invalid GlauxEntry.via_ir"),
        ({"canonical": None}, "invalid GlauxEntry.canonical"),
        ({"name": []}, "invalid contract name"),
    ],
)
def test_invalid_lock_metadata(repo, change, error):
    lock = read(repo / LOCK)
    next(c for c in lock["contracts"] if c["name"] == "GlauxEntry").update(change)
    write(repo / LOCK, lock)
    failure(repo, LOCK, error)


@pytest.mark.parametrize(
    "change,error",
    [
        ({"private": True}, "private or unpublished SDK"),
        ({"private": "false"}, "private or unpublished SDK"),
        ({"unpublished": True}, "private or unpublished SDK"),
        ({"publishConfig": {"access": "restricted"}}, "expected public publishConfig.access"),
        ({"publishConfig": {"access": "public", "private": False}}, "unexpected publishConfig key"),
        ({"publishConfig": {"access": "public", "registry": "https://example.org"}}, "unexpected publishConfig key"),
        ({"publishConfig": {"access": "public", "tag": None}}, "invalid publishConfig.tag"),
        ({"publishConfig": None}, "expected public publishConfig.access"),
        ({"version": ""}, "invalid SDK version"),
        ({"version": 12}, "invalid SDK version"),
        ({"version": "0.11.0"}, f"SDK version must match release {EXPECTED_VERSION}"),
        ({"version": "0.12.0"}, f"SDK version must match release {EXPECTED_VERSION}"),
        ({"version": f"{EXPECTED_VERSION}-alpha.1"}, f"SDK version must match release {EXPECTED_VERSION}"),
        ({"version": "9.9.9"}, f"SDK version must match release {EXPECTED_VERSION}"),
        ({"scripts": []}, "expected scripts object"),
        ({"scripts": {"test": "test"}}, "missing scripts.build"),
        ({"scripts": {"build": "build", "test": "  "}}, "missing scripts.test"),
    ],
)
def test_sdk_publishability(repo, change, error):
    write(repo / PACKAGE, read(repo / PACKAGE) | change)
    failure(repo, PACKAGE, error)


def test_optional_tag_and_no_script_disclosure(repo):
    package = read(repo / PACKAGE)
    package["publishConfig"] = {"access": "public"}
    package["scripts"] = {"build": "DO_NOT_ECHO" * 8192, "test": "DO_NOT_ECHO"}
    write(repo / PACKAGE, package)
    output = repo / "out.json"
    result = run("--root", repo, "--json-out", output)
    assert result.returncode == 0
    assert "DO_NOT_ECHO" not in result.stdout + result.stderr + output.read_text()
    assert read(output)["sdk"]["has_build_script"] is True
    assert read(output)["sdk"]["has_test_script"] is True


def test_output_is_deterministic_and_atomically_replaced(repo):
    output = repo / "out.json"
    assert run("--root", repo, "--json-out", output).returncode == 0
    before = output.read_bytes()
    inode = output.stat().st_ino
    assert run("--root", repo, "--json-out", output).returncode == 0
    assert output.read_bytes() == before and output.stat().st_ino != inode
    assert str(repo).encode() not in before
    assert run("--json-out", output).returncode == 0
    assert output.read_bytes() == before


def test_replace_failure_preserves_existing_report_and_cleans_up(repo, monkeypatch):
    output = repo / "report.json"
    assert run("--root", repo, "--json-out", output).returncode == 0
    before = output.read_bytes()
    files = set(repo.iterdir())
    (repo / LOCK).unlink()

    def fail_replace(source, target):
        raise OSError("untrusted detail")

    monkeypatch.setattr(os, "replace", fail_replace)
    result = run("--root", repo, "--json-out", output)
    assert result.returncode == 2 and result.stderr == "Cannot write readiness report.\n"
    assert output.read_bytes() == before
    assert set(repo.iterdir()) == files - {repo / LOCK}


@pytest.mark.parametrize("filename", [*RECORDS, PACKAGE, LOCK, *REQUIRED])
def test_output_cannot_replace_input(repo, filename):
    target = repo / "sdk" / ".." / filename
    before = target.read_bytes()
    invalid_cli("--root", repo, "--json-out", target)
    assert target.read_bytes() == before


@pytest.mark.parametrize("filename", [*RECORDS, LOCK, PACKAGE, *REQUIRED])
def test_output_cannot_create_missing_input(repo, filename):
    target = repo / filename
    target.unlink()
    invalid_cli("--root", repo, "--json-out", target)
    invalid_cli("--root", repo, "--json-out", target.with_name(target.name.upper()))
    assert not target.exists()


def test_unrelated_output_preserved(repo):
    path = repo / "other.json"
    write(path, {"schema": "some-other-tool/1"})
    before = path.read_bytes()
    invalid_cli("--root", repo, "--json-out", path)
    assert path.read_bytes() == before


def test_input_size_limit(repo):
    path = repo / RECORDS[0]
    path.write_bytes(path.read_bytes() + b" " * (4 * 1024 * 1024))
    failure(repo, RECORDS[0], "JSON exceeds 4 MiB")


@pytest.mark.parametrize("folder", PROTECTED)
def test_output_and_evidence_refuse_protected_trees_even_with_aliases(repo, folder):
    protected = repo / folder
    protected.mkdir(exist_ok=True)
    alias = repo / "alias"
    alias.symlink_to(protected, target_is_directory=True)
    mixed = repo / folder.upper()
    mixed.mkdir(exist_ok=True)
    for parent in (protected, alias, mixed):
        target = parent / "unused.json"
        invalid_cli("--root", repo, "--json-out", target)
        assert not target.exists()
        evidence = parent / "report.json"
        write(evidence, {"issue": 3, "release": EXPECTED_RELEASE})
        invalid_cli("--root", repo, "--require-evidence", "--evidence", f"3={evidence}")


def test_symlinked_temporary_parent_allowed(repo):
    private = repo / "private" / "tmp"
    private.mkdir(parents=True)
    link = repo / "tmp"
    link.symlink_to(private, target_is_directory=True)
    output = link / "report.json"
    assert run("--root", repo, "--json-out", output).returncode == 0
    assert read(private / "report.json")["offline_ok"] is True
    assert run("--root", repo, "--json-out", output).returncode == 0


@pytest.mark.parametrize("kind", ["symlink", "dangling", "hardlink", "parent", "directory", "fifo", "absent-parent"])
def test_unsafe_output(repo, kind):
    target = repo / "target"
    # A prior report would otherwise be eligible for replacement.
    original = repo / "prior.json"
    assert run("--root", repo, "--json-out", original).returncode == 0
    before = original.read_bytes()
    if kind == "symlink":
        target.symlink_to(original)
    elif kind == "dangling":
        target.symlink_to(repo / "missing")
    elif kind == "hardlink":
        target.hardlink_to(original)
    elif kind == "parent":
        target.symlink_to(repo / "docs", target_is_directory=True)
        target = target / "result"
    elif kind == "directory":
        target.mkdir()
    elif kind == "fifo":
        os.mkfifo(target)
    else:
        target = target / "result"
    invalid_cli("--root", repo, "--json-out", target)
    assert original.read_bytes() == before
    if kind in ("symlink", "dangling"):
        assert target.is_symlink() and not (repo / "missing").exists()
    if kind in ("parent", "absent-parent"):
        assert not target.exists()


def test_previous_report_used_as_evidence_cannot_be_overwritten(repo):
    output = repo / "prior.json"
    assert run("--root", repo, "--json-out", output).returncode == 0
    before = output.read_bytes()
    invalid_cli("--root", repo, "--evidence", f"3={output}", "--json-out", output)
    assert output.read_bytes() == before


@pytest.mark.parametrize("filename", [*RECORDS, PACKAGE, LOCK, *REQUIRED, SCRIPT])
def test_evidence_cannot_be_gate_input(repo, filename):
    path = repo / filename
    invalid_cli("--root", repo, "--evidence", f"3={path}")
    if path != SCRIPT:
        alias = repo / "alias.json"
        alias.hardlink_to(path)
        invalid_cli("--root", repo, "--evidence", f"3={alias}")


def test_evidence_attached_to_one_issue_without_claiming_live_success(repo):
    evidence = repo / "evidence.json"
    write(evidence, {"issue": "46", "release": EXPECTED_RELEASE, "ok": True, "mode": "rpc", "note": "operator-only"})
    output = repo / "report.json"
    result = run("--root", repo, "--evidence", f"#46={evidence}", "--json-out", output)
    assert result.returncode == 0
    checks = read(output)["operator_checks"]
    assert checks["#46"]["status"] == "evidence-supplied-unverified"
    assert checks["#46"]["sha256"] == hashlib.sha256(evidence.read_bytes()).hexdigest()
    assert all(c["status"] == "operator-live-pending" for key, c in checks.items() if key != "#46")
    assert "operator-only" not in output.read_text() + result.stdout
    invalid_cli("--root", repo, "--evidence", f"46={evidence}", "--json-out", evidence)
    assert read(evidence)["note"] == "operator-only"


@pytest.mark.parametrize(
    "bad,error",
    [
        (b'{"ok":false,"ok":true}', "duplicate JSON key"),
        (b"{}", "empty evidence report"),
        (b"null", "expected a JSON object"),
        (b"{", "invalid JSON"),
    ],
)
def test_malformed_evidence_fails_offline(repo, bad, error):
    evidence = repo / "evidence.json"
    evidence.write_bytes(bad)
    failure(repo, "#3 evidence", error, "--evidence", f"3={evidence}")


@pytest.mark.parametrize(
    "change,error",
    [
        ({"schema": gate.SCHEMA}, "readiness report is not evidence"),
        ({"issue": None}, "wrong evidence issue"),
        ({"issue": 4}, "wrong evidence issue"),
        ({"issue": "4"}, "wrong evidence issue"),
        ({"issue": 3.0}, "wrong evidence issue"),
        ({"release": None}, "wrong evidence release"),
        ({"release": "v0.11.0"}, "wrong evidence release"),
        ({"release": "v0.12.0"}, "wrong evidence release"),
        ({"ok": False}, "evidence reports failure"),
        *[
            ({"status": status}, "evidence reports failure")
            for status in ("fail", "failed", "error", "pending", " FAIL ")
        ],
    ],
)
def test_evidence_envelope_rejected(repo, change, error):
    path = repo / "evidence.json"
    envelope = {"issue": 3, "release": EXPECTED_RELEASE} | change
    write(path, {key: value for key, value in envelope.items() if value is not None})
    _, report = failure(repo, "#3 evidence", error, "--require-evidence", "--evidence", f"3={path}")
    assert "sha256" not in report["operator_checks"]["#3"]


def test_evidence_reuse_rejected_even_by_hardlink(repo):
    evidence = repo / "evidence.json"
    write(evidence, {"ok": True})
    alias = repo / "another.json"
    alias.hardlink_to(evidence)
    for other in (evidence, alias):
        invalid_cli("--root", repo, "--evidence", f"3={evidence}", "--evidence", f"4={other}")


def test_require_evidence_checks_every_issue_without_claiming_success(repo):
    args = ["--require-evidence"]
    issues = (3, 4, 46, 47, 5)
    for issue in issues:
        _, report = failure(repo, f"#{issue} evidence", "missing required report", *args)
        assert len(report["errors"]) == len(issues) - issues.index(issue)
        path = repo / f"report-{issue}.json"
        write(path, {"issue": issue, "release": EXPECTED_RELEASE})
        args.extend(("--evidence", f"{issue}={path}"))
    result = run("--root", repo, *args)
    assert result.returncode == 0
    assert result.stdout.count("evidence-supplied-unverified") == 5


def test_invalid_arguments_and_paths_are_bounded(repo):
    for args in (
        ["--root", repo / "missing"],
        ["--root", ""],
        ["--json-out", ""],
        ["--evidence", f"3={repo / 'missing'}"],
        ["--evidence", f"99={repo / PACKAGE}"],
        ["--evidence", f"3={repo / PACKAGE}", "--evidence", f"3={repo / LOCK}"],
        ["--unknown" + "X" * 8000],
    ):
        invalid_cli(*args)


def test_bounded_deterministic_diagnostics(repo):
    key = "DO_NOT_ECHO" * 8192
    (repo / PACKAGE).write_text(f'{{"{key}":1,"{key}":2}}')
    # Truncate the outer array so even parsers that accept this depth reject it.
    (repo / LOCK).write_text("[" * 4000 + "]" * 3999)
    result, report = failure(repo, PACKAGE, "duplicate JSON key")
    again, second = failure(repo, LOCK, "invalid JSON")
    assert report == second and result.stderr == again.stderr
    assert len(report["errors"]) == 2 and len(result.stderr) < 1024
    assert "DO_NOT_ECHO" not in result.stderr + result.stdout + json.dumps(report)
    assert all(len(error) < 160 for error in report["errors"])


def test_changelog_release_drives_default_target_and_accepts_v012(repo):
    (repo / CHANGELOG).write_text("# Changelog\n\n## [Unreleased]\n\n## [0.12.0] - 2026-12-18\n", encoding="utf-8")
    package = read(repo / PACKAGE)
    package["version"] = "0.12.0"
    write(repo / PACKAGE, package)
    output = repo / "out.json"
    result = run("--root", repo, "--json-out", output)
    assert result.returncode == 0, result.stderr
    assert "v0.12.0 offline checks PASS" in result.stdout
    assert read(output)["release"] == "v0.12.0"
    assert read(output)["sdk"]["version"] == "0.12.0"


def test_explicit_release_flag_checks_alignment_and_rejects_invalid(repo):
    output = repo / "out.json"
    result = run("--root", repo, "--release", EXPECTED_RELEASE, "--json-out", output)
    assert result.returncode == 0, result.stderr
    assert read(output)["release"] == EXPECTED_RELEASE

    result, report = failure(repo, CHANGELOG, "latest release must match requested release", "--release", "v0.12.0")
    assert f"{PACKAGE}: SDK version must match release 0.12.0" in report["errors"]

    for bad in ("", "0.13.0", "v0.11.0", "v0.12.0-alpha.1", "vbad", "v1.2"):
        invalid_cli("--root", repo, "--release", bad)


@pytest.mark.parametrize(
    "content,error",
    [
        ("", "missing release heading"),
        ("# Changelog\n\n## [Unreleased]\n", "missing release heading"),
        ("## [0.11.0] - 2026-12-16\n", "latest release must be at least v0.12.0"),
        ("## [0.12.0-alpha.1] - 2026-12-16\n", "latest release must be at least v0.12.0"),
        ("## [DO_NOT_ECHO] - 2026-12-24\n", "invalid release heading"),
    ],
)
def test_invalid_changelog_headings(repo, content, error):
    (repo / CHANGELOG).write_text(content, encoding="utf-8")
    result, report = failure(repo, CHANGELOG, error)
    assert "DO_NOT_ECHO" not in result.stdout + result.stderr + json.dumps(report)


def test_changelog_rejects_oversized_symlink_and_invalid_utf8(repo):
    path = repo / CHANGELOG
    path.write_bytes(b"\xff\xfe")
    failure(repo, CHANGELOG, "invalid UTF-8")

    path.write_bytes(b" " * (4 * 1024 * 1024 + 1))
    failure(repo, CHANGELOG, "file exceeds 4 MiB")

    other = repo / "other.md"
    other.write_text("## [0.13.0] - 2026-12-24\n", encoding="utf-8")
    path.unlink()
    path.symlink_to(other)
    failure(repo, CHANGELOG, "expected a regular file")


def test_changelog_prerelease_after_baseline_requires_matching_sdk(repo):
    (repo / CHANGELOG).write_text("## [0.13.0-rc.1] - 2026-12-24\n", encoding="utf-8")
    failure(repo, PACKAGE, "SDK version must match release 0.13.0-rc.1")
    package = read(repo / PACKAGE)
    package["version"] = "0.13.0-rc.1"
    write(repo / PACKAGE, package)
    assert run("--root", repo).returncode == 0

