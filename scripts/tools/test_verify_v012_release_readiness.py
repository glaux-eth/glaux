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
REQUIRED = (
    "docs/device-probe/index.html",
    "docs/adr-pre-canonical-v1.md",
    "docs/add-a-chain.md",
    "scripts/tools/verify_device_probe.py",
    "scripts/tools/verify_recovery_proof.py",
)
CONTRACTS = {"P256Verifier", "GlauxSlhVerifier", "GlauxChecks", "GlauxCold", "GlauxAccount", "GlauxEntry"}


def read(path):
    return json.loads(path.read_bytes())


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


def failure(repo, source):
    output = repo / "out.json"
    result = run("--root", repo, "--json-out", output)
    assert result.returncode == 1, result
    assert "FAIL" in result.stderr
    report = read(output)
    assert report["offline_ok"] is False
    assert any(source in error for error in report["errors"])
    return result, report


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
    assert "PASS" in result.stdout and "v0.12.0" in result.stdout
    report = read(output)
    assert report["offline_ok"] is True and report["errors"] == []
    assert set(report["chain_ids"]) == set(CHAINS)
    assert report["addresses"] == read(ROOT / RECORDS[0])["addresses"]
    assert set(report["core_contracts"].values()) == CONTRACTS
    sdk = report["sdk"]
    package = read(ROOT / PACKAGE)
    assert sdk["version"] == package["version"]
    assert sdk["scripts"] == {key: package["scripts"][key] for key in ("build", "test")}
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
    _, report = failure(repo, RECORDS[2])
    assert not report["addresses"]


@pytest.mark.parametrize("filename", [*RECORDS, LOCK, PACKAGE, *REQUIRED])
def test_missing_required_input(repo, filename):
    (repo / filename).unlink()
    failure(repo, filename)


@pytest.mark.parametrize("filename", [RECORDS[1], LOCK, PACKAGE])
@pytest.mark.parametrize("bad", [b"{", b"\xff", b"[]", b"NaN", b"Infinity", b"-Infinity", b"1e9999"])
def test_invalid_json(repo, filename, bad):
    path = repo / filename
    if bad in (b"NaN", b"Infinity", b"-Infinity", b"1e9999"):
        bad = b'{"value":' + bad + b',' + path.read_bytes()[1:]
    path.write_bytes(bad)
    failure(repo, filename)


@pytest.mark.parametrize("filename,key", [(RECORDS[0], "F"), (LOCK, "name"), (PACKAGE, "build")])
def test_duplicate_nested_key_even_if_last_value_would_pass(repo, filename, key):
    path = repo / filename
    text = path.read_text()
    path.write_text(text.replace(f'"{key}":', f'"{key}": null, "{key}":', 1))
    failure(repo, filename)


@pytest.mark.parametrize(
    "change",
    [
        {"chain_id": 421614},
        {"chain_id": 11155111.0},
        {"canonical": 0},
        {"manifest_schema": "other"},
        {"tx_hashes": {"X": "0x" + "aa" * 32}},
        {"verified_codehashes": {}},
        {"addresses": None},
    ],
)
def test_record_schema(repo, change):
    path = repo / RECORDS[0]
    write(path, read(path) | change)
    failure(repo, RECORDS[0])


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
    failure(repo, RECORDS[0])


@pytest.mark.parametrize("name", sorted(CONTRACTS))
def test_each_core_contract_required(repo, name):
    lock = read(repo / LOCK)
    lock["contracts"] = [c for c in lock["contracts"] if c["name"] != name]
    write(repo / LOCK, lock)
    failure(repo, LOCK)


@pytest.mark.parametrize("field", ["runtime_keccak", "initcode_keccak"])
@pytest.mark.parametrize("value", ["", None, "01" * 32, "0x" + "00" * 32, "0x" + "ff" * 31, "0x" + "xz" * 32])
def test_lock_hashes(repo, field, value):
    lock = read(repo / LOCK)
    next(c for c in lock["contracts"] if c["name"] == "GlauxAccount")[field] = value
    write(repo / LOCK, lock)
    failure(repo, LOCK)


def test_duplicate_contract(repo):
    lock = read(repo / LOCK)
    lock["contracts"].append(next(c for c in lock["contracts"] if c["name"] == "GlauxCold"))
    write(repo / LOCK, lock)
    failure(repo, LOCK)


@pytest.mark.parametrize("change", [{"solc": ""}, {"via_ir": 1}, {"canonical": None}, {"name": []}])
def test_invalid_lock_metadata(repo, change):
    lock = read(repo / LOCK)
    next(c for c in lock["contracts"] if c["name"] == "GlauxEntry").update(change)
    write(repo / LOCK, lock)
    failure(repo, LOCK)


@pytest.mark.parametrize(
    "change",
    [
        {"private": True},
        {"private": "false"},
        {"unpublished": True},
        {"publishConfig": {"access": "restricted"}},
        {"publishConfig": {"access": "public", "private": True}},
        {"publishConfig": None},
        {"version": ""},
        {"version": 12},
        {"scripts": []},
        {"scripts": {"test": "test"}},
        {"scripts": {"build": "build", "test": "  "}},
    ],
)
def test_sdk_publishability(repo, change):
    write(repo / PACKAGE, read(repo / PACKAGE) | change)
    failure(repo, PACKAGE)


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
    assert result.returncode == 2 and "untrusted detail" not in result.stderr
    assert output.read_bytes() == before
    assert set(repo.iterdir()) == files - {repo / LOCK}


@pytest.mark.parametrize("filename", [*RECORDS, PACKAGE, LOCK, *REQUIRED])
def test_output_cannot_replace_input(repo, filename):
    target = repo / "sdk" / ".." / filename
    before = target.read_bytes()
    assert run("--root", repo, "--json-out", target).returncode == 2
    assert target.read_bytes() == before


def test_output_cannot_create_missing_input(repo):
    target = repo / RECORDS[0]
    target.unlink()
    assert run("--root", repo, "--json-out", target).returncode == 2
    assert not target.exists()


def test_unrelated_output_preserved(repo):
    path = repo / "other.json"
    write(path, {"schema": "some-other-tool/1"})
    before = path.read_bytes()
    assert run("--root", repo, "--json-out", path).returncode == 2
    assert path.read_bytes() == before


def test_input_size_limit(repo):
    path = repo / RECORDS[0]
    path.write_bytes(path.read_bytes() + b" " * (4 * 1024 * 1024))
    failure(repo, RECORDS[0])


@pytest.mark.parametrize("kind", ["symlink", "dangling", "hardlink", "parent", "directory", "absent-parent"])
def test_unsafe_output(repo, kind):
    target = repo / "target"
    original = repo / LOCK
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
    else:
        target = target / "result"
    assert run("--root", repo, "--json-out", target).returncode == 2
    assert original.read_bytes() == before
    if kind in ("symlink", "dangling"):
        assert target.is_symlink() and not (repo / "missing").exists()
    if kind in ("parent", "absent-parent"):
        assert not target.exists()


def test_evidence_attached_to_one_issue_without_claiming_live_success(repo):
    evidence = repo / "evidence.json"
    write(evidence, {"ok": True, "mode": "rpc", "note": "operator-only"})
    output = repo / "report.json"
    result = run("--root", repo, "--evidence", f"#46={evidence}", "--json-out", output)
    assert result.returncode == 0
    checks = read(output)["operator_checks"]
    assert checks["#46"]["status"] == "evidence-supplied-unverified"
    assert checks["#46"]["sha256"] == hashlib.sha256(evidence.read_bytes()).hexdigest()
    assert all(c["status"] == "operator-live-pending" for key, c in checks.items() if key != "#46")
    assert "operator-only" not in output.read_text() + result.stdout
    assert run("--root", repo, "--evidence", f"46={evidence}", "--json-out", evidence).returncode == 2
    assert read(evidence)["note"] == "operator-only"


@pytest.mark.parametrize("bad", [b'{"ok":false,"ok":true}', b"{}", b"null", b"{"])
def test_malformed_evidence_fails_offline(repo, bad):
    evidence = repo / "evidence.json"
    evidence.write_bytes(bad)
    assert run("--root", repo, "--evidence", f"3={evidence}").returncode == 1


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
        result = run(*args)
        assert result.returncode == 2 and 0 < len(result.stderr) < 256


def test_bounded_deterministic_diagnostics(repo):
    key = "DO_NOT_ECHO" * 8192
    (repo / PACKAGE).write_text(f'{{"{key}":1,"{key}":2}}')
    (repo / LOCK).write_text("[" * 4000 + "]" * 4000)
    result, report = failure(repo, PACKAGE)
    again, second = failure(repo, LOCK)
    assert report == second and result.stderr == again.stderr
    assert len(report["errors"]) == 2 and len(result.stderr) < 1024
    assert "DO_NOT_ECHO" not in result.stderr + result.stdout + json.dumps(report)
    assert all(len(error) < 160 for error in report["errors"])
