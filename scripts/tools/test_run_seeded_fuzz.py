"""Verify the seeded fuzz runner without invoking Git or Forge."""

import argparse
import hashlib
import json
import re
import subprocess
from unittest.mock import Mock

import pytest

from scripts.tools import run_seeded_fuzz as fuzz

COMMIT = "abcd" * 10
SEED = "0x" + "0aBc" * 16
SUITE = "test/Example.t.sol:ExampleTest"
BUILD_OK = subprocess.CompletedProcess(["forge", "build"], 0)


def forge_result(*statuses, returncode=0, runs=8, duration="1ms"):
    results = {
        f"testFuzz_case{index}(uint256)": {"status": status, "kind": {"Fuzz": {"runs": runs}}}
        for index, status in enumerate(statuses)
    }
    return subprocess.CompletedProcess(
        ["forge"], returncode, stdout=json.dumps({SUITE: {"duration": duration, "test_results": results}}),
    )


@pytest.fixture
def campaign(monkeypatch, tmp_path):
    monkeypatch.setattr(fuzz, "REPO_ROOT", tmp_path)
    git = subprocess.CompletedProcess(["git"], 0, stdout=COMMIT + "\n")
    command = Mock()
    monkeypatch.setattr(fuzz.subprocess, "run", command)
    report = tmp_path / "report.json"
    args = ["--json-out", str(report), "--fuzz-runs", "8", "--fuzz-seed", SEED]

    def run(*responses, arguments=args, git_response=git):
        command.reset_mock()
        command.side_effect = [git_response, *responses]
        return fuzz.main(arguments)

    return run, command, report


@pytest.mark.parametrize("seed", [SEED, "0x" + "0" * 64, "0x" + "F" * 64])
def test_seed_preserves_exact_hex(seed):
    assert fuzz.parse_seed(seed) == seed


@pytest.mark.parametrize("seed", ["", SEED[2:], SEED[:-1], SEED + "0", "0x" + "g" * 64, SEED + "\n"])
def test_invalid_seed(seed):
    with pytest.raises(argparse.ArgumentTypeError):
        fuzz.parse_seed(seed)


@pytest.mark.parametrize("runs", [1, fuzz.DEFAULT_RUNS, fuzz.MAX_RUNS])
def test_valid_run_count(runs):
    assert fuzz.parse_runs(str(runs)) == runs


@pytest.mark.parametrize(
    "runs",
    ["", "0", "00008", "-1", str(fuzz.MAX_RUNS + 1), "1.5", "1e3", " 8", pytest.param("9" * 5000, id="oversized")],
)
def test_invalid_run_count(runs):
    with pytest.raises(argparse.ArgumentTypeError):
        fuzz.parse_runs(runs)


def test_both_offline_profiles(campaign, monkeypatch, tmp_path):
    monkeypatch.setenv("FOUNDRY_FUZZ_SEED", "ignored")
    monkeypatch.setenv("FOUNDRY_PROFILE", "ignored")
    monkeypatch.setenv("DAPP_TEST_FUZZ_RUNS", "ignored")
    run, command, _ = campaign
    success = forge_result("Success")
    assert run(BUILD_OK, success, BUILD_OK, success) == 0

    git, prague_build, prague, osaka_build, osaka = command.call_args_list
    assert git.args[0] == ["git", "rev-parse", "--verify", "HEAD"]
    for build, call, config, out, cache in (
        (prague_build, prague, "foundry.toml", "out", "cache"),
        (osaka_build, osaka, "foundry.osaka.toml", "out-osaka", "cache/osaka"),
    ):
        assert build.args[0] == ["forge", "build", "--offline", "--quiet", "--out", out, "--cache-path", cache]
        assert build.kwargs["env"] == call.kwargs["env"]
        args = call.args[0]
        assert args[:7] == ["forge", "test", "--offline", "--fuzz-runs", "8", "--fuzz-seed", SEED]
        assert "--json" in args
        assert args[args.index("--out") + 1] == out
        assert args[args.index("--cache-path") + 1] == cache
        pattern = args[args.index("--match-test") + 1]
        assert re.search(pattern, "testFuzz_input(uint256)")
        assert re.search(pattern, "test_input(uint256)")
        assert not re.search(pattern, "test_input()")
        assert call.kwargs["cwd"] == tmp_path
        env = call.kwargs["env"]
        assert env["FOUNDRY_CONFIG"] == config
        assert env["FOUNDRY_PROFILE"] == "default"
        assert "FOUNDRY_FUZZ_SEED" not in env
        assert "DAPP_TEST_FUZZ_RUNS" not in env

    assert "--code-size-limit" not in prague.args[0]
    assert osaka.args[0][osaka.args[0].index("--code-size-limit") + 1] == "300000"
    exclusions = osaka.args[0][osaka.args[0].index("--no-match-test") + 1]
    assert re.search(exclusions, "testFuzz_worlds_body_missing_static_fields(uint8)")
    key = "FOUNDRY_FUZZ_FAILURE_PERSIST_DIR"
    assert prague.kwargs["env"][key] != osaka.kwargs["env"][key]
    assert run(BUILD_OK, success, BUILD_OK, success) == 0
    assert command.call_args_list[2].kwargs["env"][key] != prague.kwargs["env"][key]


def test_report_is_deterministic_and_preserves_inline_runs(campaign):
    run, _, report = campaign
    assert run(BUILD_OK, forge_result("Success"), BUILD_OK, forge_result("Success", "Skipped", runs=4096)) == 0
    first = report.read_bytes()
    assert run(
        BUILD_OK, forge_result("Success", duration="2ms"),
        BUILD_OK, forge_result("Success", "Skipped", runs=4096, duration="3ms"),
    ) == 0
    assert report.read_bytes() == first
    assert first.endswith(b"\n")
    assert json.loads(first) == {
        "commit": COMMIT,
        "seed": SEED,
        "runs": 8,
        "profiles": {
            "prague": {
                "passed": 1, "failed": 0, "skipped": 0, "returncode": 0, "status": "passed", "run_overrides": {},
            },
            "osaka": {
                "passed": 1, "failed": 0, "skipped": 1, "returncode": 0, "status": "passed",
                "run_overrides": {f"{SUITE} testFuzz_case0(uint256)": 4096},
            },
        },
    }


@pytest.mark.parametrize("statuses, returncode, failed", [(("Success",), 7, 0), (("Success", "Failure"), 1, 1)])
def test_nonzero_forge_exit_fails_even_with_a_pass(campaign, statuses, returncode, failed):
    run, command, report = campaign
    assert run(BUILD_OK, forge_result(*statuses, returncode=returncode), BUILD_OK, forge_result("Success")) == 1
    assert command.call_count == 5
    profiles = json.loads(report.read_bytes())["profiles"]
    assert profiles["prague"] == {
        "failed": failed, "passed": 1, "returncode": returncode, "skipped": 0, "status": "failed", "run_overrides": {},
    }
    assert profiles["osaka"]["status"] == "passed"


@pytest.mark.parametrize("output", ["", "not JSON", "{}", '{"bad": {"test_results": []}}'])
def test_missing_or_invalid_results_fail_closed(campaign, output):
    run, _, report = campaign
    no_result = subprocess.CompletedProcess(["forge"], 0, stdout=output)
    assert run(BUILD_OK, no_result, BUILD_OK, forge_result("Success")) == 1
    assert json.loads(report.read_bytes())["profiles"]["prague"]["status"] == "error"


def test_all_skipped_profile_is_an_error(campaign):
    run, _, report = campaign
    skipped = forge_result("Skipped", "Skipped")
    assert run(BUILD_OK, skipped, BUILD_OK, forge_result("Success")) == 1
    profiles = json.loads(report.read_bytes())["profiles"]
    assert profiles["prague"] == {
        "status": "error", "returncode": 0, "passed": 0, "failed": 0, "skipped": 2, "run_overrides": {},
    }
    assert profiles["osaka"]["status"] == "passed"


def test_pass_without_fuzz_kind_is_an_error(campaign):
    run, _, report = campaign
    output = {SUITE: {"test_results": {"test_example()": {"status": "Success", "kind": {"Standard": 1}}}}}
    non_fuzz_pass = subprocess.CompletedProcess(["forge"], 0, stdout=json.dumps(output))
    assert run(BUILD_OK, non_fuzz_pass, BUILD_OK, forge_result("Success")) == 1
    profiles = json.loads(report.read_bytes())["profiles"]
    assert profiles["prague"]["status"] == "error"
    assert profiles["osaka"]["status"] == "passed"


def test_build_failure_is_reported_and_other_profile_still_runs(campaign):
    run, command, report = campaign
    build_failed = subprocess.CompletedProcess(["forge", "build"], 3)
    assert run(build_failed, BUILD_OK, forge_result("Success")) == 1
    assert [call.args[0][1] for call in command.call_args_list] == ["rev-parse", "build", "build", "test"]
    profiles = json.loads(report.read_bytes())["profiles"]
    assert profiles["prague"]["status"] == "error"
    assert profiles["prague"]["returncode"] == 3
    assert profiles["osaka"]["status"] == "passed"


def test_missing_forge_fails_closed(campaign):
    run, _, report = campaign
    assert run(FileNotFoundError("forge"), FileNotFoundError("forge")) == 1
    for result in json.loads(report.read_bytes())["profiles"].values():
        assert result["status"] == "error"
        assert result["returncode"] is None


def test_dry_run_uses_commit_seed_and_does_not_invoke_forge(campaign, capsys):
    run, command, report = campaign
    seed = "0x" + hashlib.sha256(COMMIT.encode("ascii")).hexdigest()
    args = ["--dry-run", "--json-out", str(report)]
    assert run(arguments=args) == 0
    first = report.read_bytes()
    assert run(arguments=args) == 0
    assert report.read_bytes() == first
    assert command.call_count == 1
    payload = json.loads(first)
    assert payload["seed"] == seed
    assert payload["runs"] == fuzz.DEFAULT_RUNS
    assert {profile: result["status"] for profile, result in payload["profiles"].items()} == {
        "prague": "dry-run", "osaka": "dry-run",
    }
    assert f"forge test --offline --fuzz-runs {fuzz.DEFAULT_RUNS} --fuzz-seed {seed}" in capsys.readouterr().out


@pytest.mark.parametrize("args", [["--fuzz-runs", "0"], ["--fuzz-seed", "0x1234"]])
def test_invalid_cli_arguments_exit_two(campaign, args):
    run, command, report = campaign
    with pytest.raises(SystemExit) as exc:
        run(arguments=args)
    assert exc.value.code == 2
    command.assert_not_called()
    assert not report.exists()


def test_git_failure_exits_two(campaign):
    run, command, report = campaign
    git_failure = subprocess.CalledProcessError(128, ["git", "rev-parse", "--verify", "HEAD"])
    assert run(git_response=git_failure) == 2
    command.assert_called_once()
    assert not report.exists()


def test_report_write_error_exits_two(campaign, tmp_path):
    run, _, _ = campaign
    assert run(arguments=["--dry-run", "--json-out", str(tmp_path)]) == 2
