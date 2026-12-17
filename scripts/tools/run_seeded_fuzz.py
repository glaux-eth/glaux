#!/usr/bin/env python3
"""Run seeded Forge 1.7.1 fuzz tests on Prague and Osaka.

Install the pinned Solidity compilers and test dependency using the setup in
.github/workflows/fuzz-assurance.yml. Run from a clean checkout to reproduce CI.
"""

import argparse
import hashlib
import json
import os
import re
import shlex
import subprocess
import sys
import tempfile
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
DEFAULT_RUNS = 1024
MAX_RUNS = 10_000
PROFILES = {
    "prague": ("foundry.toml", "out", "cache"),
    "osaka": ("foundry.osaka.toml", "out-osaka", "cache/osaka"),
}
TEST_STATUSES = {"Success": "passed", "Failure": "failed", "Skipped": "skipped"}


def parse_seed(value: str) -> str:
    if not re.fullmatch(r"0x[0-9a-fA-F]{64}", value):
        raise argparse.ArgumentTypeError("seed must be 0x followed by 64 hexadecimal digits")
    return value


def parse_runs(value: str) -> int:
    if re.fullmatch(r"[0-9]{1,5}", value) and 1 <= int(value) <= MAX_RUNS:
        return int(value)
    raise argparse.ArgumentTypeError(f"runs must be an integer from 1 through {MAX_RUNS}")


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
                if type(actual) is not int or actual < 1:
                    raise ValueError(f"{name} has an invalid fuzz run count")
                if actual != runs:
                    overrides[name] = actual
            elif status == "failed":
                findings.append(f"{name} failed: {details.get('reason')!r}")
    return counts, overrides, findings


def run_profile(profile: str, runs: int, seed: str, scratch: Path) -> dict:
    build, test = forge_commands(profile, runs, seed)
    # Use the repository settings and a fresh counterexample directory for each run.
    env = {name: value for name, value in os.environ.items() if not name.startswith(("FOUNDRY_", "DAPP_"))}
    env.update(
        FOUNDRY_CONFIG=PROFILES[profile][0],
        FOUNDRY_PROFILE="default",
        FOUNDRY_FUZZ_FAILURE_PERSIST_DIR=str(scratch / profile),
    )
    print(f"Running {profile} with {runs} runs per fuzz test and seed {seed}", flush=True)
    result = {"status": "error", "returncode": None, "passed": 0, "failed": 0, "skipped": 0, "run_overrides": {}}
    try:
        compiled = subprocess.run(build, cwd=REPO_ROOT, env=env, check=False)
        if compiled.returncode:
            print(f"{profile}: Forge build exited {compiled.returncode}", file=sys.stderr)
            result["returncode"] = compiled.returncode
            return result
        process = subprocess.run(
            test, cwd=REPO_ROOT, env=env, stdout=subprocess.PIPE, encoding="utf-8", errors="replace", check=False,
        )
    except OSError as exc:
        print(f"{profile}: {exc}", file=sys.stderr)
        return result

    result["returncode"] = process.returncode
    try:
        counts, overrides, findings = count_results(process.stdout, runs)
    except (AttributeError, KeyError, TypeError, ValueError):
        print(f"{profile}: no usable Forge test results (exit {process.returncode})", file=sys.stderr)
        return result

    result.update(counts)
    result["run_overrides"] = overrides
    for finding in findings:
        print(f"{profile}: {finding}", file=sys.stderr)
    if process.returncode or findings:
        result["status"] = "failed"
    elif counts["passed"]:
        result["status"] = "passed"
    else:
        print(f"{profile}: no fuzz tests passed", file=sys.stderr)
    return result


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
        help=f"default runs per test before inline overrides (default {DEFAULT_RUNS})",
    )
    parser.add_argument("--fuzz-seed", type=parse_seed, help="32-byte hex seed (defaults to SHA-256 of Git HEAD)")
    parser.add_argument("--json-out", type=Path, default=REPO_ROOT / "cache/seeded-fuzz.json", help="JSON report path")
    parser.add_argument("--dry-run", action="store_true", help="show the commands and write a dry-run report")
    args = parser.parse_args(argv)

    try:
        commit = subprocess.run(
            ["git", "rev-parse", "--verify", "HEAD"], cwd=REPO_ROOT, text=True, stdout=subprocess.PIPE, check=True,
        ).stdout.strip()
        seed = args.fuzz_seed or "0x" + hashlib.sha256(commit.encode("ascii")).hexdigest()
        if args.dry_run:
            profiles = {}
            for profile, (config, _, _) in PROFILES.items():
                for command in forge_commands(profile, args.fuzz_runs, seed):
                    print(f"{profile}: FOUNDRY_CONFIG={config} {shlex.join(command)}")
                profiles[profile] = {
                    "status": "dry-run", "returncode": None, "passed": 0, "failed": 0, "skipped": 0,
                    "run_overrides": {},
                }
        else:
            cache = REPO_ROOT / "cache"
            cache.mkdir(exist_ok=True)
            with tempfile.TemporaryDirectory(prefix="seeded-fuzz-", dir=cache) as scratch:
                profiles = {
                    profile: run_profile(profile, args.fuzz_runs, seed, Path(scratch))
                    for profile in PROFILES
                }
        write_report(args.json_out, {"commit": commit, "seed": seed, "runs": args.fuzz_runs, "profiles": profiles})
    except (OSError, subprocess.CalledProcessError) as exc:
        print(f"run_seeded_fuzz: {exc}", file=sys.stderr)
        return 2
    print(f"Wrote {args.json_out}")
    return int(any(result["status"] not in {"passed", "dry-run"} for result in profiles.values()))


if __name__ == "__main__":
    sys.exit(main())
