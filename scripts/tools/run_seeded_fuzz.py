#!/usr/bin/env python3
"""Run seeded Forge 1.7.1 fuzz tests and invariant campaigns on Prague and Osaka.

Install the pinned Solidity compilers and test dependency using the setup in
.github/workflows/fuzz-assurance.yml. Run from a clean checkout to reproduce CI.
"""

import argparse
import contextlib
import hashlib
import json
import os
import re
import shlex
import subprocess
import sys
import tempfile
from collections.abc import Callable
from pathlib import Path
from time import monotonic

REPO_ROOT = Path(__file__).resolve().parents[2]
DEFAULT_RUNS = 1024
MIN_RUNS = 2
MAX_RUNS = 100_000
PROFILES = {
    "prague": ("foundry.toml", "out", "cache"),
    "osaka": ("foundry.osaka.toml", "out-osaka", "cache/osaka"),
}
# Baseline of tests selected by the Forge filters below. Osaka excludes three
# additional fuzz tests, while both profiles run the same invariant campaigns.
MIN_FUZZ_TESTS = {"prague": 147, "osaka": 144}
MIN_INVARIANT_TESTS = 4
TEST_STATUSES = {"Success": "passed", "Failure": "failed", "Skipped": "skipped"}


def parse_seed(value: str) -> str:
    if not re.fullmatch(r"0x[0-9a-fA-F]{64}", value):
        raise argparse.ArgumentTypeError("seed must be 0x followed by 64 hexadecimal digits")
    return value


def parse_runs(value: str) -> int:
    if re.fullmatch(r"[1-9][0-9]{0,4}|100000", value) and (runs := int(value)) >= MIN_RUNS:
        return runs
    raise argparse.ArgumentTypeError(f"runs must be an integer from {MIN_RUNS} through {MAX_RUNS}")


def forge_commands(profile: str, runs: int, seed: str) -> tuple[list[str], list[str]]:
    _, out, cache = PROFILES[profile]
    paths = ["--out", out, "--cache-path", cache]
    # The filtered test build can omit fixtures that tests load by artifact name.
    build = ["forge", "build", "--offline", "--quiet", *paths]
    excluded = "PqbPropsTest|PqbKitParityTest|PqbReaderTest"
    if profile == "osaka":
        excluded += "|SpendWorldSequencesTest|SpendWorldStepsTest"
    test = [
        "forge", "test", "--offline", "--fuzz-runs", str(runs), "--fuzz-seed", seed,
        "--json", "--threads", "1", *paths,
        # Forge matches full signatures. Fuzz tests take at least one argument.
        "--match-test", r"^test[^(]*\([^)]",
        # Follow CI's exclusions for the untracked PQB corpus.
        "--no-match-path", "test/pqb-{migra,modlock,pqspend}/*",
        "--no-match-contract", f"^({excluded})$",
    ]
    if profile == "osaka":
        test.extend([
            "--code-size-limit", "300000",
            "--no-match-test",
            r"^testFuzz_worlds_body_(dynamic_offset_outside|missing_static_fields|wrong_uint8_width)\(",
        ])
    return build, test


def invariant_command(profile: str, seed: str) -> list[str]:
    _, out, cache = PROFILES[profile]
    # Run and depth counts come from the Foundry settings and inline overrides, not --fuzz-runs.
    command = [
        "forge", "test", "--offline", "--fuzz-seed", seed, "--json", "--threads", "1",
        "--out", out, "--cache-path", cache,
        "--match-test", "^invariant_",
        "--no-match-path", "test/pqb-*",
    ]
    if profile == "osaka":
        command.extend(["--code-size-limit", "300000"])
    return command


def count_results(output: str, runs: int) -> tuple[dict[str, int], dict[str, int], list[str]]:
    counts = dict.fromkeys(TEST_STATUSES.values(), 0)
    overrides = {}
    findings = []
    for suite, result in json.loads(output).items():
        for test, details in result["test_results"].items():
            status = TEST_STATUSES[details["status"]]
            counts[status] += 1
            name = f"{suite} {test}"
            if status == "passed":
                actual = details["kind"]["Fuzz"]["runs"]
                if type(actual) is not int or actual < MIN_RUNS:
                    raise ValueError(f"{name} must report at least {MIN_RUNS} fuzz runs")
                if actual != runs:
                    overrides[name] = actual
            elif status == "failed":
                findings.append(f"{name} failed: {details.get('reason')!r}")
            else:
                findings.append(f"{name} skipped")
    return counts, overrides, findings


def count_invariants(output: str) -> tuple[dict[str, int], dict[str, dict], list[str]]:
    counts = dict.fromkeys(TEST_STATUSES.values(), 0)
    tests = {}
    findings = []
    for suite, result in json.loads(output).items():
        for test, details in result["test_results"].items():
            status = TEST_STATUSES[details["status"]]
            name = f"{suite} {test}"
            if status == "failed":
                findings.append(f"{name} failed: {details.get('reason')!r}")
                # Forge records suite setup failures as a synthetic Unit result.
                if test == "setUp()":
                    continue
            elif status == "skipped":
                findings.append(f"{name} skipped")

            campaign = details.get("kind", {}).get("Invariant")
            counters = {}
            if status == "passed" or campaign is not None:
                counters = {field: campaign[field] for field in ("runs", "calls", "reverts")}
                if any(type(value) is not int or value < 0 for value in counters.values()):
                    raise ValueError(f"{name} has invalid invariant counters")
                if status == "passed" and counters["runs"] == 0:
                    raise ValueError(f"{name} has an invalid invariant run count")
                if "depth" in campaign:
                    counters["depth"] = campaign["depth"]
            counts[status] += 1
            tests[name] = {"status": status, **counters}
    return counts, tests, findings


def new_phase(status: str = "error", **extra) -> dict:
    return {
        "status": status, "returncode": None, "passed": 0, "failed": 0, "skipped": 0, "duration_seconds": 0.0, **extra,
    }


def run_phase(
    label: str, kind: str, command: list[str], env: dict[str, str], parse: Callable, detail_key: str, result: dict,
    *, minimum: int,
) -> None:
    """Run one Forge test pass and record its outcome in result."""
    started = monotonic()
    try:
        process = subprocess.run(
            command, cwd=REPO_ROOT, env=env, stdout=subprocess.PIPE, encoding="utf-8", errors="replace", check=False,
        )
    except OSError as exc:
        print(f"{label}: {exc}", file=sys.stderr)
        return
    result["duration_seconds"] = round(monotonic() - started, 3)
    result["returncode"] = process.returncode
    try:
        counts, details, findings = parse(process.stdout)
    except (AttributeError, KeyError, TypeError, ValueError) as exc:
        print(f"{label}: no usable Forge {kind} results (exit {process.returncode}): {exc}", file=sys.stderr)
        return

    result.update(counts)
    result[detail_key] = details
    for finding in findings:
        print(f"{label}: {finding}", file=sys.stderr)
    if process.returncode or findings:
        result["status"] = "failed"
    elif counts["passed"] < minimum:
        print(f"{label}: {counts['passed']} {kind} tests passed (minimum {minimum})", file=sys.stderr)
    else:
        result["status"] = "passed"


def run_profile(profile: str, runs: int, seed: str, failures: Path, include_invariants: bool = False) -> dict:
    build, test = forge_commands(profile, runs, seed)
    # Use the repository settings and a separate counterexample directory for each profile and phase.
    env = {name: value for name, value in os.environ.items() if not name.startswith(("FOUNDRY_", "DAPP_"))}
    env.update(
        FOUNDRY_CONFIG=PROFILES[profile][0],
        FOUNDRY_PROFILE="default",
        FOUNDRY_FUZZ_FAILURE_PERSIST_DIR=str(failures / profile / "fuzz"),
    )
    print(f"Running {profile} with {runs} runs per fuzz test and seed {seed}", flush=True)
    result = new_phase(run_overrides={})
    if include_invariants:
        result["invariants"] = new_phase(count=0, tests={})
    try:
        compiled = subprocess.run(build, cwd=REPO_ROOT, env=env, check=False)
    except OSError as exc:
        print(f"{profile}: {exc}", file=sys.stderr)
        return result
    if compiled.returncode:
        print(f"{profile}: Forge build exited {compiled.returncode}", file=sys.stderr)
        result["returncode"] = compiled.returncode
        return result

    run_phase(
        profile, "fuzz", test, env, lambda output: count_results(output, runs), "run_overrides", result,
        minimum=MIN_FUZZ_TESTS[profile],
    )
    if include_invariants:
        directory = str(failures / profile / "invariant")
        # Forge configures fuzz and invariant persistence separately.
        env = {**env, "FOUNDRY_FUZZ_FAILURE_PERSIST_DIR": directory, "FOUNDRY_INVARIANT_FAILURE_PERSIST_DIR": directory}
        invariants = result["invariants"]
        run_phase(
            f"{profile} invariants", "invariant", invariant_command(profile, seed), env, count_invariants, "tests",
            invariants, minimum=MIN_INVARIANT_TESTS,
        )
        invariants["count"] = len(invariants["tests"])
    return result


def render_summary(report: dict) -> str:
    lines = [
        "### Seeded fuzz assurance",
        "",
        f"- Commit: `{report['commit']}`",
        f"- Seed: `{report['seed']}`",
        f"- Default runs per fuzz test: {report['runs']}",
        f"- Profile selection: `{report['profile_selection']}`",
        "",
        "| Profile | Phase | Status | Passed | Failed | Skipped | Duration (s) |",
        "| --- | --- | --- | ---: | ---: | ---: | ---: |",
    ]
    invariant_rows = []
    for profile, result in report["profiles"].items():
        for phase, data in (("fuzz", result), ("invariant", result.get("invariants"))):
            if data:
                lines.append(
                    f"| {profile} | {phase} | {data['status']} | {data['passed']} | {data['failed']} "
                    f"| {data['skipped']} | {data['duration_seconds']} |"
                )
        for name, test in result.get("invariants", {}).get("tests", {}).items():
            invariant_rows.append(
                f"| {profile} | `{name}` | {test['status']} | {test.get('runs', '-')} | {test.get('depth', '-')} "
                f"| {test.get('calls', '-')} | {test.get('reverts', '-')} |"
            )
    if invariant_rows:
        lines += [
            "",
            "| Profile | Invariant | Status | Runs | Depth | Calls | Reverts |",
            "| --- | --- | --- | ---: | ---: | ---: | ---: |",
            *invariant_rows,
        ]
    return "\n".join(lines) + "\n"


def write_report(path: Path, report: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile(dir=path.parent, mode="w", encoding="utf-8", newline="\n", delete=False) as handle:
        temporary = Path(handle.name)
        try:
            handle.write(json.dumps(report, indent=2, sort_keys=True) + "\n")
            handle.close()
            temporary.replace(path)
        finally:
            temporary.unlink(missing_ok=True)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument(
        "--fuzz-runs", type=parse_runs, default=DEFAULT_RUNS,
        help=f"default runs per test before inline overrides ({MIN_RUNS} through {MAX_RUNS}, default {DEFAULT_RUNS})",
    )
    parser.add_argument("--fuzz-seed", type=parse_seed, help="32-byte hex seed (defaults to SHA-256 of Git HEAD)")
    parser.add_argument(
        "--json-out", "--out-json", type=Path, default=REPO_ROOT / "cache/seeded-fuzz.json", help="JSON report path",
    )
    parser.add_argument("--out-summary", type=Path, help="append a Markdown summary to this file")
    parser.add_argument("--profile", choices=("both", *PROFILES), default="both", help="profiles to run (default both)")
    invariants = parser.add_mutually_exclusive_group()
    invariants.add_argument("--include-invariants", action="store_true", help="also run invariant_* campaigns")
    invariants.add_argument(
        "--no-invariants", dest="include_invariants", action="store_false", help="run fuzz tests only (default)",
    )
    parser.add_argument(
        "--persist-failures-dir", type=Path,
        help="keep counterexamples here; Forge replays any already saved (default: temporary directory)",
    )
    parser.add_argument("--dry-run", action="store_true", help="show the commands and write a dry-run report")
    args = parser.parse_args(argv)
    if args.out_summary and os.path.realpath(args.out_summary) == os.path.realpath(args.json_out):
        parser.error("--out-summary and --json-out must use different paths")
    selected = list(PROFILES) if args.profile == "both" else [args.profile]

    try:
        commit = subprocess.run(
            ["git", "rev-parse", "--verify", "HEAD"], cwd=REPO_ROOT, text=True, stdout=subprocess.PIPE, check=True,
        ).stdout.strip()
        seed = args.fuzz_seed or "0x" + hashlib.sha256(commit.encode("ascii")).hexdigest()
        if args.dry_run:
            profiles = {}
            for profile in selected:
                commands = list(forge_commands(profile, args.fuzz_runs, seed))
                profiles[profile] = new_phase("dry-run", run_overrides={})
                if args.include_invariants:
                    commands.append(invariant_command(profile, seed))
                    profiles[profile]["invariants"] = new_phase("dry-run", count=0, tests={})
                for command in commands:
                    print(f"{profile}: FOUNDRY_CONFIG={PROFILES[profile][0]} {shlex.join(command)}")
        else:
            cache = REPO_ROOT / "cache"
            cache.mkdir(exist_ok=True)
            if args.persist_failures_dir:
                persisted = args.persist_failures_dir.resolve()
                persisted.mkdir(parents=True, exist_ok=True)
                directory = contextlib.nullcontext(persisted)
            else:
                directory = tempfile.TemporaryDirectory(prefix="seeded-fuzz-", dir=cache)
            with directory as failures:
                profiles = {
                    profile: run_profile(profile, args.fuzz_runs, seed, Path(failures), args.include_invariants)
                    for profile in selected
                }
        report = {
            "commit": commit, "seed": seed, "runs": args.fuzz_runs, "profile_selection": args.profile,
            "profiles": profiles,
        }
        write_report(args.json_out, report)
        if args.out_summary:
            with args.out_summary.open("a", encoding="utf-8", newline="\n") as handle:
                handle.write(render_summary(report))
    except (OSError, subprocess.CalledProcessError) as exc:
        print(f"run_seeded_fuzz: {exc}", file=sys.stderr)
        return 2
    print(f"Wrote {args.json_out}")
    phases = [phase for result in profiles.values() for phase in (result, result.get("invariants")) if phase]
    return int(any(phase["status"] not in {"passed", "dry-run"} for phase in phases))


if __name__ == "__main__":
    sys.exit(main())
