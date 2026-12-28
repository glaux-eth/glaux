"""Verify the seeded fuzz runner without invoking Git or Forge."""

import argparse
import hashlib
import json
import re
import subprocess
from pathlib import Path
from unittest.mock import Mock

import pytest

from scripts.tools import run_seeded_fuzz as fuzz

COMMIT = "abcd" * 10
SEED = "0x" + "0aBc" * 16
SUITE = "test/Example.t.sol:ExampleTest"
BUILD_OK = subprocess.CompletedProcess(["forge", "build"], 0)
GIT_OK = subprocess.CompletedProcess(["git"], 0, stdout=COMMIT + "\n")
FUZZ_DIR = "FOUNDRY_FUZZ_FAILURE_PERSIST_DIR"
INVARIANT_DIR = "FOUNDRY_INVARIANT_FAILURE_PERSIST_DIR"


def forge_result(*statuses, returncode=0, runs=8, duration="1ms"):
    results = {
        f"testFuzz_case{index}(uint256)": {"status": status, "kind": {"Fuzz": {"runs": runs}}}
        for index, status in enumerate(statuses)
    }
    return subprocess.CompletedProcess(
        ["forge"], returncode, stdout=json.dumps({SUITE: {"duration": duration, "test_results": results}}),
    )


def invariant_result(*statuses, returncode=0, runs=32, calls=1024, **extra):
    kind = {"Invariant": {"runs": runs, "calls": calls, "reverts": 0, **extra}}
    results = {f"invariant_case{index}()": {"status": status, "kind": kind} for index, status in enumerate(statuses)}
    return subprocess.CompletedProcess(["forge"], returncode, stdout=json.dumps({SUITE: {"test_results": results}}))


def campaign_args(report, *extra):
    return ["--json-out", str(report), "--fuzz-runs", "8", "--fuzz-seed", SEED, *extra]


@pytest.fixture
def mocked_campaign(monkeypatch, tmp_path):
    monkeypatch.setattr(fuzz, "REPO_ROOT", tmp_path)
    monkeypatch.setattr(fuzz, "monotonic", Mock(return_value=0.0))
    command = Mock()
    monkeypatch.setattr(fuzz.subprocess, "run", command)
    report = tmp_path / "report.json"
    args = campaign_args(report)

    def run(*responses, arguments=args, git_response=GIT_OK):
        command.reset_mock()
        command.side_effect = [git_response, *responses]
        return fuzz.main(arguments)

    return run, command, report


@pytest.fixture
def campaign(monkeypatch, mocked_campaign):
    # Keep fixtures for individual Forge outcomes small.
    monkeypatch.setattr(fuzz, "MIN_FUZZ_TESTS", dict.fromkeys(fuzz.PROFILES, 1))
    monkeypatch.setattr(fuzz, "MIN_INVARIANT_TESTS", 1)
    return mocked_campaign


@pytest.mark.parametrize("seed", [SEED, "0x" + "0" * 64, "0x" + "F" * 64])
def test_seed_preserves_exact_hex(seed):
    assert fuzz.parse_seed(seed) == seed


@pytest.mark.parametrize("seed", ["", SEED[2:], SEED[:-1], SEED + "0", "0x" + "g" * 64, SEED + "\n"])
def test_invalid_seed(seed):
    with pytest.raises(argparse.ArgumentTypeError):
        fuzz.parse_seed(seed)


@pytest.mark.parametrize("runs", [2, fuzz.DEFAULT_RUNS, fuzz.MAX_RUNS])
def test_valid_run_count(runs):
    assert fuzz.parse_runs(str(runs)) == runs


@pytest.mark.parametrize(
    "runs",
    [
        "", "0", "1", "00008", "-1", str(fuzz.MAX_RUNS + 1), "1.5", "1e3", " 8",
        pytest.param("9" * 5000, id="oversized"),
    ],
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
    assert run(BUILD_OK, forge_result("Success"), BUILD_OK, forge_result("Success", runs=4096)) == 0
    first = report.read_bytes()
    assert run(
        BUILD_OK, forge_result("Success", duration="2ms"),
        BUILD_OK, forge_result("Success", runs=4096, duration="3ms"),
    ) == 0
    assert report.read_bytes() == first
    assert first.endswith(b"\n")
    assert json.loads(first) == {
        "commit": COMMIT,
        "seed": SEED,
        "runs": 8,
        "profile_selection": "both",
        "profiles": {
            "prague": {
                "passed": 1, "failed": 0, "skipped": 0, "returncode": 0, "status": "passed", "run_overrides": {},
                "duration_seconds": 0.0,
            },
            "osaka": {
                "passed": 1, "failed": 0, "skipped": 0, "returncode": 0, "status": "passed",
                "run_overrides": {f"{SUITE} testFuzz_case0(uint256)": 4096}, "duration_seconds": 0.0,
            },
        },
    }


@pytest.mark.parametrize("phase", ["fuzz", "invariant"])
def test_unexpected_skip_fails_even_with_a_pass(campaign, capsys, phase):
    run, _, report = campaign
    arguments = campaign_args(report, "--profile", "prague", "--include-invariants")
    fuzzed = forge_result("Success", "Skipped") if phase == "fuzz" else forge_result("Success")
    invariants = invariant_result("Success", "Skipped") if phase == "invariant" else invariant_result("Success")
    assert run(BUILD_OK, fuzzed, invariants, arguments=arguments) == 1
    profile = json.loads(report.read_bytes())["profiles"]["prague"]
    result = profile if phase == "fuzz" else profile["invariants"]
    assert (result["status"], result["passed"], result["skipped"], result["returncode"]) == ("failed", 1, 1, 0)
    assert f"{SUITE} " in capsys.readouterr().err


@pytest.mark.parametrize(("profile", "fuzz_tests"), [("prague", 147), ("osaka", 144)])
def test_ci_phase_minimums(mocked_campaign, capsys, profile, fuzz_tests):
    run, _, report = mocked_campaign
    summary = report.with_suffix(".md")
    arguments = [
        "--profile", profile, "--include-invariants", "--persist-failures-dir", str(report.parent / "failures"),
        "--out-json", str(report), "--out-summary", str(summary), "--fuzz-runs=1024", f"--fuzz-seed={SEED}",
    ]
    fuzzed = forge_result(*(["Success"] * fuzz_tests), runs=1024)
    invariants = invariant_result(*(["Success"] * 4))
    assert run(BUILD_OK, fuzzed, invariants, arguments=arguments) == 0
    missing_fuzz_test = forge_result(*(["Success"] * (fuzz_tests - 1)), runs=1024)
    assert run(BUILD_OK, missing_fuzz_test, invariants, arguments=arguments) == 1
    assert json.loads(report.read_bytes())["profiles"][profile]["status"] == "error"
    assert run(BUILD_OK, fuzzed, invariant_result("Success", "Success", "Success"), arguments=arguments) == 1
    assert json.loads(report.read_bytes())["profiles"][profile]["invariants"]["status"] == "error"
    stderr = capsys.readouterr().err
    assert f"{fuzz_tests - 1} fuzz tests passed (minimum {fuzz_tests})" in stderr
    assert "3 invariant tests passed (minimum 4)" in stderr


def test_one_reported_fuzz_run_fails_closed(campaign, capsys):
    run, _, report = campaign
    arguments = campaign_args(report, "--profile", "prague")
    assert run(BUILD_OK, forge_result("Success", runs=1), arguments=arguments) == 1
    assert "must report at least 2 fuzz runs" in capsys.readouterr().err


@pytest.mark.parametrize("statuses, returncode, failed", [(("Success",), 7, 0), (("Success", "Failure"), 1, 1)])
def test_nonzero_forge_exit_fails_even_with_a_pass(campaign, statuses, returncode, failed):
    run, command, report = campaign
    assert run(BUILD_OK, forge_result(*statuses, returncode=returncode), BUILD_OK, forge_result("Success")) == 1
    assert command.call_count == 5
    profiles = json.loads(report.read_bytes())["profiles"]
    assert profiles["prague"] == {
        "failed": failed, "passed": 1, "returncode": returncode, "skipped": 0, "status": "failed", "run_overrides": {},
        "duration_seconds": 0.0,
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
        "status": "failed", "returncode": 0, "passed": 0, "failed": 0, "skipped": 2, "run_overrides": {},
        "duration_seconds": 0.0,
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


@pytest.mark.parametrize("args", [["--fuzz-runs", "0"], ["--fuzz-runs", "1"], ["--fuzz-seed", "0x1234"]])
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


def test_summary_write_error_exits_two(campaign, tmp_path):
    run, _, report = campaign
    assert run(arguments=["--dry-run", "--json-out", str(report), "--out-summary", str(tmp_path)]) == 2


@pytest.mark.parametrize("use_symlink", [False, True])
def test_json_and_summary_cannot_share_a_path(campaign, tmp_path, use_symlink):
    run, command, report = campaign
    original = '{"existing": true}\n'
    report.write_text(original, encoding="utf-8")
    summary = report
    if use_symlink:
        summary = tmp_path / "summary.md"
        summary.symlink_to(report)
    arguments = ["--dry-run", "--out-json", str(report), "--out-summary", str(summary)]
    with pytest.raises(SystemExit) as exc:
        run(arguments=arguments)
    assert exc.value.code == 2
    command.assert_not_called()
    assert report.read_text(encoding="utf-8") == original


def test_run_limit_is_one_hundred_thousand():
    assert fuzz.DEFAULT_RUNS == 1024
    assert fuzz.parse_runs("100000") == fuzz.MAX_RUNS == 100_000
    for value in ("100001", "999999"):
        with pytest.raises(argparse.ArgumentTypeError):
            fuzz.parse_runs(value)


@pytest.mark.parametrize(
    "selection, configs",
    [
        ("prague", ["foundry.toml"]),
        ("osaka", ["foundry.osaka.toml"]),
        ("both", ["foundry.toml", "foundry.osaka.toml"]),
    ],
)
def test_profile_selection(campaign, selection, configs):
    run, command, report = campaign
    responses = [BUILD_OK, forge_result("Success")] * len(configs)
    assert run(*responses, arguments=campaign_args(report, "--profile", selection)) == 0
    calls = command.call_args_list[1:]
    assert [call.args[0][1] for call in calls] == ["build", "test"] * len(configs)
    assert [call.kwargs["env"]["FOUNDRY_CONFIG"] for call in calls[1::2]] == configs
    payload = json.loads(report.read_bytes())
    assert payload["profile_selection"] == selection
    assert len(payload["profiles"]) == len(configs)


def test_unknown_profile_exits_two(campaign):
    run, command, report = campaign
    with pytest.raises(SystemExit) as exc:
        run(arguments=campaign_args(report, "--profile", "cancun"))
    assert exc.value.code == 2
    command.assert_not_called()


@pytest.mark.parametrize("extra", [[], ["--no-invariants"]])
def test_invariants_are_opt_in(campaign, extra):
    run, command, report = campaign
    success = forge_result("Success")
    assert run(BUILD_OK, success, BUILD_OK, success, arguments=campaign_args(report, *extra)) == 0
    assert command.call_count == 5
    for result in json.loads(report.read_bytes())["profiles"].values():
        assert "invariants" not in result


def test_invariant_commands(campaign):
    run, command, report = campaign
    fuzzed, invariants = forge_result("Success"), invariant_result("Success")
    responses = [BUILD_OK, fuzzed, invariants] * 2
    assert run(*responses, arguments=campaign_args(report, "--include-invariants")) == 0

    calls = command.call_args_list
    assert [call.args[0][1] for call in calls[1:]] == ["build", "test", "test"] * 2
    for fuzz_call, call, profile, out, cache in (
        (calls[2], calls[3], "prague", "out", "cache"),
        (calls[5], calls[6], "osaka", "out-osaka", "cache/osaka"),
    ):
        args = call.args[0]
        assert args[:3] == ["forge", "test", "--offline"]
        assert "--json" in args
        assert "--fuzz-runs" not in args
        for flag, value in (
            ("--fuzz-seed", SEED), ("--threads", "1"), ("--out", out), ("--cache-path", cache),
            ("--match-test", "^invariant_"), ("--no-match-path", "test/pqb-*"),
        ):
            assert args[args.index(flag) + 1] == value
        assert ("--code-size-limit" in args) == (profile == "osaka")
        env = call.kwargs["env"]
        assert env["FOUNDRY_CONFIG"] == fuzz_call.kwargs["env"]["FOUNDRY_CONFIG"]
        assert env[FUZZ_DIR] == env[INVARIANT_DIR]
        assert Path(env[FUZZ_DIR]).parts[-2:] == (profile, "invariant")
        assert Path(fuzz_call.kwargs["env"][FUZZ_DIR]).parts[-2:] == (profile, "fuzz")
    osaka = calls[6].args[0]
    assert osaka[osaka.index("--code-size-limit") + 1] == "300000"


def test_invariant_report_and_summary(campaign, monkeypatch, tmp_path):
    monkeypatch.setattr(fuzz, "monotonic", Mock(side_effect=[10.0, 12.5, 20.0, 21.25]))
    run, _, _ = campaign
    report = tmp_path / "out.json"
    summary = tmp_path / "summary.md"
    summary.write_text("earlier\n", encoding="utf-8")
    arguments = [
        "--out-json", str(report), "--out-summary", str(summary), "--fuzz-runs", "8", "--fuzz-seed", SEED,
        "--profile", "prague", "--include-invariants",
    ]
    # Forge 1.7.1 emits aggregate counters, per-handler metrics, and no depth.
    invariants = invariant_result(
        "Success", reverts=3, metrics={"test/Handler.sol:Handler.act": {"calls": 1024, "reverts": 3, "discards": 0}},
        failed_corpus_replays=0, optimization_best_value=None,
    )
    assert run(BUILD_OK, forge_result("Success"), invariants, arguments=arguments) == 0

    result = json.loads(report.read_bytes())["profiles"]["prague"]
    assert result["duration_seconds"] == 2.5
    name = f"{SUITE} invariant_case0()"
    assert result["invariants"] == {
        "status": "passed", "returncode": 0, "count": 1, "passed": 1, "failed": 0, "skipped": 0,
        "duration_seconds": 1.25, "tests": {name: {"status": "passed", "runs": 32, "calls": 1024, "reverts": 3}},
    }
    text = summary.read_text(encoding="utf-8")
    assert text.startswith("earlier\n### Seeded fuzz assurance\n")
    assert f"- Seed: `{SEED}`" in text
    assert "- Profile selection: `prague`" in text
    assert "| prague | fuzz | passed | 1 | 0 | 0 | 2.5 |" in text
    assert "| prague | invariant | passed | 1 | 0 | 0 | 1.25 |" in text
    assert f"| prague | `{name}` | passed | 32 | - | 1024 | 3 |" in text


def test_invariant_depth_is_recorded_when_forge_reports_it(campaign):
    run, _, report = campaign
    arguments = campaign_args(report, "--profile", "prague", "--include-invariants")
    assert run(BUILD_OK, forge_result("Success"), invariant_result("Success", depth=32), arguments=arguments) == 0
    tests = json.loads(report.read_bytes())["profiles"]["prague"]["invariants"]["tests"]
    assert tests[f"{SUITE} invariant_case0()"]["depth"] == 32


@pytest.mark.parametrize(
    "response, status, count",
    [
        pytest.param(subprocess.CompletedProcess(["forge"], 0, stdout="{}"), "error", 0, id="no-match"),
        pytest.param(subprocess.CompletedProcess(["forge"], 0, stdout="No tests"), "error", 0, id="not-json"),
        pytest.param(invariant_result("Skipped"), "failed", 1, id="all-skipped"),
        pytest.param(invariant_result("Success", runs=0), "error", 0, id="zero-runs"),
        pytest.param(invariant_result("Success", calls=None), "error", 0, id="invalid-calls"),
        pytest.param(invariant_result("Success", reverts=-1), "error", 0, id="invalid-reverts"),
        pytest.param(forge_result("Success"), "error", 0, id="not-invariant"),
        pytest.param(invariant_result("Success", "Failure", returncode=1), "failed", 2, id="failure"),
        pytest.param(invariant_result("Success", returncode=7), "failed", 1, id="forge-exit"),
        pytest.param(FileNotFoundError("forge"), "error", 0, id="missing-forge"),
    ],
)
def test_invariant_problems_fail_closed(campaign, response, status, count):
    run, _, report = campaign
    arguments = campaign_args(report, "--profile", "prague", "--include-invariants")
    assert run(BUILD_OK, forge_result("Success"), response, arguments=arguments) == 1
    result = json.loads(report.read_bytes())["profiles"]["prague"]
    assert result["status"] == "passed"
    assert result["invariants"]["status"] == status
    assert result["invariants"]["count"] == count


def test_invariant_setup_failure_is_not_counted_as_a_campaign(campaign, capsys):
    run, _, report = campaign
    response = subprocess.CompletedProcess(["forge"], 1, stdout=json.dumps({
        SUITE: {"test_results": {"setUp()": {
            "status": "Failure", "reason": "vm.getCode: no matching artifact found", "kind": {"Unit": {"gas": 0}},
        }}},
    }))
    arguments = campaign_args(report, "--profile", "prague", "--include-invariants")
    assert run(BUILD_OK, forge_result("Success"), response, arguments=arguments) == 1
    phase = json.loads(report.read_bytes())["profiles"]["prague"]["invariants"]
    assert (phase["status"], phase["returncode"], phase["count"], phase["failed"], phase["tests"]) == (
        "failed", 1, 0, 0, {},
    )
    assert "setUp() failed: 'vm.getCode: no matching artifact found'" in capsys.readouterr().err


def test_fuzz_failure_still_runs_invariants(campaign):
    run, command, report = campaign
    arguments = campaign_args(report, "--include-invariants")
    assert run(
        BUILD_OK, forge_result("Failure", returncode=1), invariant_result("Success"),
        BUILD_OK, forge_result("Success"), invariant_result("Success"), arguments=arguments,
    ) == 1
    assert command.call_count == 7
    profiles = json.loads(report.read_bytes())["profiles"]
    assert profiles["prague"]["status"] == "failed"
    assert profiles["prague"]["invariants"]["status"] == "passed"
    assert profiles["osaka"]["status"] == "passed"
    assert profiles["osaka"]["invariants"]["status"] == "passed"


def test_build_failure_marks_invariants_as_error(campaign):
    run, command, report = campaign
    build_failed = subprocess.CompletedProcess(["forge", "build"], 3)
    arguments = campaign_args(report, "--profile", "osaka", "--include-invariants")
    assert run(build_failed, arguments=arguments) == 1
    assert command.call_count == 2
    assert json.loads(report.read_bytes())["profiles"]["osaka"]["invariants"]["status"] == "error"


def test_dry_run_with_invariants(campaign, capsys):
    run, command, report = campaign
    arguments = campaign_args(report, "--dry-run", "--profile", "osaka", "--include-invariants")
    assert run(arguments=arguments) == 0
    command.assert_called_once()
    assert "--match-test '^invariant_'" in capsys.readouterr().out
    profiles = json.loads(report.read_bytes())["profiles"]
    assert list(profiles) == ["osaka"]
    assert profiles["osaka"]["invariants"]["status"] == "dry-run"


def saving_forge(directories):
    """Stand in for Forge and save one file in each counterexample directory."""

    def run(args, **kwargs):
        if args[0] == "git":
            return GIT_OK
        if args[1] == "build":
            return BUILD_OK
        directory = Path(kwargs["env"][FUZZ_DIR])
        directory.mkdir(parents=True, exist_ok=True)
        (directory / "counterexample").write_text("saved", encoding="utf-8")
        directories.append(directory)
        return invariant_result("Success") if "^invariant_" in args else forge_result("Success")

    return run


def test_persisted_failures_are_kept_apart(campaign, monkeypatch, tmp_path):
    monkeypatch.chdir(tmp_path)
    _, command, report = campaign
    directories = []
    command.side_effect = saving_forge(directories)
    arguments = campaign_args(report, "--include-invariants", "--persist-failures-dir", "failures/nested")
    assert fuzz.main(arguments) == 0
    root = tmp_path.resolve() / "failures/nested"
    assert directories == [
        root / profile / phase for profile in ("prague", "osaka") for phase in ("fuzz", "invariant")
    ]
    assert all((directory / "counterexample").is_file() for directory in directories)


def test_default_failure_directory_is_removed(campaign):
    _, command, report = campaign
    directories = []
    command.side_effect = saving_forge(directories)
    assert fuzz.main(campaign_args(report, "--include-invariants")) == 0
    assert len(set(directories)) == 4
    assert not any(directory.exists() for directory in directories)
