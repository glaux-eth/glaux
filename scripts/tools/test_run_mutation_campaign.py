"""Tests of the deterministic mutation campaign runner.

The catalog is checked against the real tree; the campaign itself runs on a
small synthetic repository with an injected runner, so no forge is needed.
"""

import contextlib
import dataclasses
import io
import json
import tempfile
import unittest
from collections import Counter
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from scripts.tools import run_mutation_campaign as campaign

GUARD_LINE = "        if (x == 0) revert();"
MODULE = "contract Guard {\n    function f(uint256 x) external pure {\n" + GUARD_LINE + "\n    }\n}\n"
TESTS = "contract GuardTest {\n    function test_zeroRejected() public {}\n}\n"


def _fake_repo(base: Path) -> tuple[Path, campaign.Mutant]:
    """Create a minimal repository with one module, one test file and a build output."""
    root = base / "repo"
    (root / "src" / "modules").mkdir(parents=True)
    (root / "test" / "modules").mkdir(parents=True)
    (root / "out").mkdir()
    (root / "src" / "modules" / "Guard.sol").write_text(MODULE, encoding="utf-8")
    (root / "test" / "modules" / "Guard.t.sol").write_text(TESTS, encoding="utf-8")
    (root / "out" / "artifact.json").write_text("{}", encoding="utf-8")
    mutant = campaign.Mutant(
        mutant_id="guard-zero-check",
        path="src/modules/Guard.sol",
        original=GUARD_LINE,
        replacement="",
        guard="a zero input is rejected",
        test_path="test/modules/Guard.t.sol",
        test_contracts=("GuardTest",),
        test_names=("test_zeroRejected",),
    )
    return root, mutant


class FakeRunner:
    """A runner that passes on the pristine module and answers `mode` on a mutated one."""

    def __init__(self, mode: str, baseline_ok: bool = True, report_pass: bool = True) -> None:
        self.mode = mode
        self.baseline_ok = baseline_ok
        self.report_pass = report_pass
        self.calls: list[tuple[list[str], Path, bool]] = []

    def __call__(self, args, cwd: Path) -> tuple[int, str]:
        text = (cwd / "src" / "modules" / "Guard.sol").read_text(encoding="utf-8")
        mutated = GUARD_LINE not in text
        self.calls.append((list(args), cwd, mutated))
        if not mutated:
            if not self.baseline_ok:
                return 1, "[FAIL: assertion failed] test_zeroRejected() (gas: 1)"
            return 0, "[PASS] test_zeroRejected() (gas: 1)" if self.report_pass else "No tests match"
        if self.mode == "kill":
            return 1, "[FAIL: call did not revert] test_zeroRejected() (gas: 1)"
        if self.mode == "survive":
            return 0, "[PASS] test_zeroRejected() (gas: 1)"
        return 1, "Error: Compiler run failed"


class CatalogTest(unittest.TestCase):
    def test_catalog_is_valid_against_the_tree(self) -> None:
        self.assertEqual(len(campaign.CATALOG), 115)
        self.assertEqual(len(campaign.ALL_MUTANTS), 153)
        self.assertEqual(campaign.ALL_MUTANTS, (*campaign.CATALOG, *campaign.CORE_CATALOG, *campaign.UPGRADE_CATALOG))
        for scope in ("modules", "core", "upgrades", "all"):
            with self.subTest(scope=scope):
                mutants = campaign.catalog_for_scope(scope)
                self.assertEqual(campaign.validate_catalog(campaign.cli.REPO_ROOT, mutants), [])
                self.assertEqual(
                    campaign.validate_catalog(
                        campaign.cli.REPO_ROOT, mutants, allowed_roots=campaign._SCOPE_ROOTS[scope]
                    ),
                    [],
                )

    def test_catalog_covers_the_required_guards_and_every_module(self) -> None:
        ids = [m.mutant_id for m in campaign.CATALOG]
        for family in ("freeze", "gas-hash", "allowlist", "nonzero-key-id", "duplicate-batch"):
            self.assertTrue(any(family in mutant_id for mutant_id in ids), family)
        modules = {
            path.relative_to(campaign.cli.REPO_ROOT).as_posix()
            for path in (campaign.cli.REPO_ROOT / "src" / "modules").glob("*.sol")
        }
        self.assertTrue(modules)
        self.assertEqual(len(modules), 26)
        self.assertLessEqual(modules, {m.path for m in campaign.CATALOG})

    def test_core_and_upgrade_coverage(self) -> None:
        root = campaign.cli.REPO_ROOT
        core = Counter(m.path for m in campaign.CORE_CATALOG)
        core_paths = {
            path.relative_to(root).as_posix()
            for directory in ("src", "src/lib")
            for path in (root / directory).glob("*.sol")
        }
        self.assertEqual(set(core), core_paths)
        self.assertEqual(len(campaign.CORE_CATALOG), 31)
        for path, minimum in {
            "src/GlauxAccount.sol": 6,
            "src/GlauxCold.sol": 5,
            "src/GlauxChecks.sol": 5,
            "src/GlauxEntry.sol": 2,
            "src/GlauxSlhVerifier.sol": 2,
            "src/lib/GlauxVerify.sol": 3,
        }.items():
            self.assertGreaterEqual(core[path], minimum, path)
        self.assertGreaterEqual(core["src/lib/GlauxState.sol"] + core["src/lib/GlauxCommit.sol"], 2)
        self.assertGreaterEqual(len(campaign.UPGRADE_CATALOG), 6)
        self.assertEqual({m.path for m in campaign.UPGRADE_CATALOG}, {"src/upgrades/GlauxCoreReplacementV2.sol"})

    def test_every_mutant_changes_exactly_one_line(self) -> None:
        ids = {m.mutant_id for m in campaign.ALL_MUTANTS}
        self.assertEqual(len(ids), len(campaign.ALL_MUTANTS))
        for m in campaign.ALL_MUTANTS:
            source = (campaign.cli.REPO_ROOT / m.path).read_text(encoding="utf-8")
            mutated = campaign.apply_mutant(source, m)
            before, after = source.split("\n"), mutated.split("\n")
            self.assertEqual(len(before), len(after), m.mutant_id)
            changed = [i for i, (a, b) in enumerate(zip(before, after, strict=True)) if a != b]
            self.assertEqual(len(changed), 1, m.mutant_id)

    def test_validation_reports_bad_entries(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root, good = _fake_repo(Path(tmp))
            self.assertEqual(campaign.validate_catalog(root, [good]), [])
            bad = [
                dataclasses.replace(good, mutant_id="Bad_Id"),
                dataclasses.replace(good, path="src/modules/../Guard.sol"),
                dataclasses.replace(good, original="        missing line;"),
                dataclasses.replace(good, replacement="if (x == 1) revert();"),
                dataclasses.replace(good, replacement=GUARD_LINE),
                dataclasses.replace(good, test_names=("test_absent",)),
                dataclasses.replace(good, test_contracts=("AbsentTest",)),
                dataclasses.replace(good, test_path="test/modules/Absent.t.sol"),
            ]
            for m in bad:
                self.assertTrue(campaign.validate_catalog(root, [m]), m)
            self.assertTrue(campaign.validate_catalog(root, [good, good]))

    def test_source_paths_are_limited_to_scope_and_reject_traversal(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root, good = _fake_repo(Path(tmp))
            for path, scope in (
                ("src/Guard.sol", "core"),
                ("src/lib/Guard.sol", "core"),
                ("src/modules/Guard.sol", "modules"),
                ("src/upgrades/Guard.sol", "upgrades"),
                ("src/other/Guard.sol", None),
                ("src/modules/nested/Guard.sol", None),
                ("src/modules/../Guard.sol", None),
                ("test/Guard.sol", None),
                ("docs/Guard.sol", None),
                ("scripts/Guard.sol", None),
            ):
                with self.subTest(path=path):
                    source = root / path
                    source.parent.mkdir(parents=True, exist_ok=True)
                    source.write_text(MODULE, encoding="utf-8")
                    mutant = dataclasses.replace(good, path=path)
                    self.assertEqual(bool(campaign.validate_catalog(root, [mutant])), scope is None)
                    for selected, allowed_roots in campaign._SCOPE_ROOTS.items():
                        self.assertEqual(
                            campaign.validate_catalog(root, [mutant], allowed_roots=allowed_roots) == [],
                            scope is not None and selected in (scope, "all"),
                            selected,
                        )

    def test_source_symlink_cannot_escape_the_allowed_root(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root, good = _fake_repo(Path(tmp))
            outside = root / "test" / "Guard.sol"
            outside.write_text(MODULE, encoding="utf-8")
            source = root / good.path
            source.unlink()
            source.symlink_to(outside)
            self.assertIn("is a symlink", campaign.validate_catalog(root, [good])[0])

    def test_apply_rejects_missing_and_ambiguous_lines(self) -> None:
        m = campaign.CATALOG[0]
        with self.assertRaises(campaign.cli.ToolError):
            campaign.apply_mutant("no such line\n", m)
        with self.assertRaises(campaign.cli.ToolError):
            campaign.apply_mutant(m.original + "\n" + m.original + "\n", m)

    def test_killer_command_targets_exact_tests(self) -> None:
        m = campaign.CATALOG[3]
        command = campaign.killer_command(m)
        self.assertEqual(command[0], "test")
        self.assertIn("--offline", command)
        self.assertEqual(command[command.index("--match-path") + 1], m.test_path)
        self.assertEqual(command[command.index("--match-contract") + 1], "^(" + "|".join(m.test_contracts) + ")$")
        self.assertTrue(command[command.index("--match-test") + 1].startswith("^(" + m.test_names[0] + "|"))
        self.assertFalse(any(arg.startswith("--ff") for arg in command))

    def test_classify(self) -> None:
        self.assertEqual(campaign.classify(0, [("PASS", "t")], ("t",)), "survived")
        self.assertEqual(campaign.classify(1, [("FAIL", "t")], ("t",)), "killed")
        self.assertEqual(campaign.classify(1, [], ("t",)), "invalid")
        self.assertEqual(campaign.classify(campaign.TIMEOUT_RC, [("FAIL", "t")], ("t",)), "invalid")

    def test_select(self) -> None:
        first, second = campaign.CATALOG[0], campaign.CATALOG[1]
        picked = campaign.select(campaign.CATALOG, [second.mutant_id, first.mutant_id, first.mutant_id])
        self.assertEqual(picked, [first, second])
        self.assertEqual(len(campaign.select(campaign.CATALOG, [])), len(campaign.CATALOG))
        with self.assertRaises(campaign.cli.ToolError):
            campaign.select(campaign.CATALOG, ["no-such-mutant"])


class CampaignTest(unittest.TestCase):
    def _run(self, runner: FakeRunner, **kwargs) -> tuple[list[campaign.Outcome], Path, Path]:
        tmp = Path(self.enterContext(tempfile.TemporaryDirectory()))
        root, mutant = _fake_repo(tmp)
        work = tmp / "work"
        work.mkdir()
        outcomes = campaign.run_campaign(root, [mutant], runner, workdir_parent=work, **kwargs)
        return outcomes, root, work

    def test_killed_mutant_leaves_the_tree_untouched_and_removes_the_copy(self) -> None:
        runner = FakeRunner("kill")
        outcomes, root, work = self._run(runner)
        self.assertEqual([o.status for o in outcomes], ["killed"])
        self.assertEqual((root / "src" / "modules" / "Guard.sol").read_text(encoding="utf-8"), MODULE)
        self.assertEqual(list(work.iterdir()), [])
        self.assertEqual([mutated for _, _, mutated in runner.calls], [False, True])
        for _, cwd, _ in runner.calls:
            self.assertFalse(cwd.resolve().is_relative_to(root.resolve()))
            self.assertFalse((cwd / "out").exists())
        self.assertEqual(campaign.findings_of(outcomes, campaign.CATALOG), [])

    def test_survivor_and_invalid_are_findings(self) -> None:
        for mode, code in (("survive", "SURVIVED"), ("invalid", "INVALID")):
            outcomes, root, _ = self._run(FakeRunner(mode))
            self.assertEqual((root / "src" / "modules" / "Guard.sol").read_text(encoding="utf-8"), MODULE)
            _, mutant = _fake_repo(root.parent / "spare")
            findings = campaign.findings_of(outcomes, [mutant])
            self.assertEqual(len(findings), 1)
            self.assertTrue(findings[0].startswith(f"{code}: guard-zero-check"), findings[0])

    def test_setup_failure_and_missing_killer_are_invalid(self) -> None:
        for result in ((1, "[FAIL: reverted] setUp() (gas: 0)"), (0, "No tests match")):
            with self.subTest(result=result):
                baseline = FakeRunner("kill")

                def runner(args, cwd):
                    code, output = baseline(args, cwd)
                    return result if code else (code, output)

                outcomes, _, _ = self._run(runner)
                self.assertEqual(outcomes[0].status, "invalid")

    def test_keep_workdir_keeps_the_copy(self) -> None:
        _, _, work = self._run(FakeRunner("kill"), keep=True)
        kept = list(work.iterdir())
        self.assertEqual(len(kept), 1)
        copied = (kept[0] / "repo" / "src" / "modules" / "Guard.sol").read_text(encoding="utf-8")
        self.assertEqual(copied, MODULE)

    def test_baseline_failures_stop_the_campaign(self) -> None:
        for runner in (FakeRunner("kill", baseline_ok=False), FakeRunner("kill", report_pass=False)):
            with self.assertRaises(campaign.cli.ToolError) as caught:
                self._run(runner)
            self.assertEqual(caught.exception.code, "BASELINE")
            self.assertEqual(len(runner.calls), 1)

    def test_builds_p256_artifact_before_the_path_filtered_baseline(self) -> None:
        tmp = Path(self.enterContext(tempfile.TemporaryDirectory()))
        root, mutant = _fake_repo(tmp)
        anchor = root / campaign.P256_ANCHOR
        anchor.parent.mkdir()
        anchor.touch()
        inner = FakeRunner("kill")
        commands = []

        def runner(args, cwd):
            commands.append(args[0])
            if args[0] == "build":
                self.assertIn(campaign.P256_ANCHOR, args)
                self.assertTrue((cwd / campaign.P256_ANCHOR).is_file())
                return 0, "Compiler run successful"
            return inner(args, cwd)

        campaign.run_campaign(root, [mutant], runner, workdir_parent=tmp)
        self.assertEqual(commands, ["build", "test", "test"])

    def test_artifact_only_harness_is_built_for_baseline_and_mutant(self) -> None:
        tmp = Path(self.enterContext(tempfile.TemporaryDirectory()))
        root, mutant = _fake_repo(tmp)
        mutant = dataclasses.replace(mutant, test_path="test/unit/GlauxCommit.t.sol")
        tests = root / mutant.test_path
        tests.parent.mkdir()
        tests.write_text(TESTS, encoding="utf-8")
        inner = FakeRunner("kill")
        calls = []

        def runner(args, cwd):
            mutated = GUARD_LINE not in (cwd / mutant.path).read_text(encoding="utf-8")
            calls.append((args[0], mutated))
            if args[0] == "build":
                self.assertIn("test/harness/LibHarness.sol", args)
                return 0, "Compiler run successful"
            return inner(args, cwd)

        outcomes = campaign.run_campaign(root, [mutant], runner, workdir_parent=tmp)
        self.assertEqual(calls, [("build", False), ("test", False), ("build", True), ("test", True)])
        self.assertEqual(outcomes[0].status, "killed")

    @staticmethod
    def _pin_copy(copy: Path) -> tuple[campaign.Mutant, Path, Path]:
        """Lay out the files that the checks pin rebinding reads in `copy`; return the mutant, target and cold."""
        mutant = next(m for m in campaign.CORE_CATALOG if m.mutant_id == "checks-pq-module-trailing")
        target = copy / mutant.path
        target.parent.mkdir()
        target.write_text(mutant.original + "\n", encoding="utf-8")
        for helper in (campaign.CHECKS_HASH_TOOL, campaign.CHECKS_HASH_CONFIG):
            (copy / helper).parent.mkdir(parents=True, exist_ok=True)
            (copy / helper).write_text("# placeholder\n", encoding="utf-8")
        cold = copy / campaign.CHECKS_PIN_SOURCE
        cold.write_text(f"bytes32 constant CHECKS_HASH = 0x{'a' * 64};\n", encoding="utf-8")
        return mutant, target, cold

    @staticmethod
    def _passing_build(mutant: campaign.Mutant):
        def runner(args, cwd):
            if args[0] == "build":
                return 0, "Compiler run successful"
            return 1, f"[FAIL: assertion failed] {mutant.test_names[0]}() (gas: 1)"

        return runner

    def test_checks_pin_files_must_be_regular_files_of_the_copy(self) -> None:
        for relative in (campaign.CHECKS_PIN_SOURCE, campaign.CHECKS_HASH_TOOL, campaign.CHECKS_HASH_CONFIG):
            with self.subTest(relative=relative):
                base = Path(self.enterContext(tempfile.TemporaryDirectory()))
                copy = base / "copy"
                copy.mkdir()
                mutant, target, _ = self._pin_copy(copy)
                outside = base / "outside.txt"
                foreign = f"bytes32 constant CHECKS_HASH = 0x{'c' * 64};\n"
                outside.write_text(foreign, encoding="utf-8")
                linked = copy / relative
                linked.unlink()
                linked.symlink_to(outside.resolve())
                with patch.object(campaign.runpy, "run_path") as run_path:
                    with self.assertRaises(campaign.cli.ToolError) as caught:
                        campaign._run_one(copy, mutant, self._passing_build(mutant), None)
                self.assertEqual(caught.exception.code, "UNSAFE_TARGET")
                self.assertIn(relative, caught.exception.detail)
                run_path.assert_not_called()
                self.assertEqual(outside.read_text(encoding="utf-8"), foreign)
                self.assertEqual(target.read_text(encoding="utf-8"), mutant.original + "\n")

    def test_copy_file_rejects_absolute_paths_and_symlinked_parent_directories(self) -> None:
        base = Path(self.enterContext(tempfile.TemporaryDirectory()))
        copy = base / "copy"
        copy.mkdir()
        outside_dir = base / "outside"
        outside_dir.mkdir()
        outside_file = outside_dir / "Guard.sol"
        outside_file.write_text(MODULE, encoding="utf-8")

        # Canonical absolute path outside `copy` must be rejected even though Path.__truediv__ ignores `copy`.
        abs_target = str(outside_file.resolve())
        with self.assertRaises(campaign.cli.ToolError) as caught_abs:
            campaign._copy_file(copy, abs_target, "abs-test")
        self.assertEqual(caught_abs.exception.code, "UNSAFE_TARGET")

        # Regular file reached through a symlinked ancestor directory must also be rejected.
        (copy / "src").mkdir()
        (copy / "src" / "modules").symlink_to(outside_dir.resolve(), target_is_directory=True)
        with self.assertRaises(campaign.cli.ToolError) as caught_parent:
            campaign._copy_file(copy, "src/modules/Guard.sol", "parent-link-test")
        self.assertEqual(caught_parent.exception.code, "UNSAFE_TARGET")

    def test_checks_pin_helper_failure_is_a_tool_error_and_restores_the_copy(self) -> None:
        copy = Path(self.enterContext(tempfile.TemporaryDirectory()))
        mutant, target, cold = self._pin_copy(copy)
        cold_before = cold.read_bytes()
        for error in (ValueError("missing artifact"), ImportError("no Crypto"), KeyError("GlauxChecks")):
            with self.subTest(error=type(error).__name__):
                with patch.object(campaign.runpy, "run_path", side_effect=error):
                    with self.assertRaises(campaign.cli.ToolError) as caught:
                        campaign._run_one(copy, mutant, self._passing_build(mutant), None)
                self.assertEqual(caught.exception.code, "CHECKS_PIN")
                self.assertEqual(target.read_text(encoding="utf-8"), mutant.original + "\n")
                self.assertEqual(cold.read_bytes(), cold_before)

    def test_checks_runtime_pin_is_rebound_and_restored_in_the_copy(self) -> None:
        copy = Path(self.enterContext(tempfile.TemporaryDirectory()))
        mutant, target, cold = self._pin_copy(copy)
        source = target.read_text(encoding="utf-8")
        pin = "bytes32 constant CHECKS_HASH = 0x{};\n"
        helper = {
            "parse_config": lambda *_: SimpleNamespace(immutables={"GlauxChecks": {}}, addresses={"pre_canonical": {}}),
            "read_json": lambda *_: {},
            "Build": lambda *_: SimpleNamespace(artifact=lambda name: name),
            "resolve_immutables": lambda *_: {},
            "materialize": lambda *_: b"runtime",
            "hex0x": lambda value: "0x" + value.hex(),
            "keccak256": lambda _: bytes.fromhex("b" * 64),
        }
        calls = []

        def runner(args, cwd):
            self.assertEqual(cwd, copy)
            self.assertEqual(target.read_text(encoding="utf-8"), "\n")
            calls.append(args[0])
            if args[0] == "build":
                self.assertIn(mutant.path, args)
                self.assertEqual(cold.read_text(encoding="utf-8"), pin.format("a" * 64))
                return 0, "Compiler run successful"
            self.assertEqual(cold.read_text(encoding="utf-8"), pin.format("b" * 64))
            return 1, f"[FAIL: assertion failed] {mutant.test_names[0]}() (gas: 1)"

        with patch.object(campaign.runpy, "run_path", return_value=helper):
            outcome = campaign._run_one(copy, mutant, runner, None)
        self.assertEqual(outcome.status, "killed")
        self.assertEqual(calls, ["build", "test"])
        self.assertEqual(target.read_text(encoding="utf-8"), source)
        self.assertEqual(cold.read_text(encoding="utf-8"), pin.format("a" * 64))

    def test_workdir_inside_the_tree_is_refused(self) -> None:
        tmp = Path(self.enterContext(tempfile.TemporaryDirectory()))
        root, mutant = _fake_repo(tmp)
        with self.assertRaises(campaign.cli.ToolError) as caught:
            campaign.run_campaign(root, [mutant], FakeRunner("kill"), workdir_parent=root / "src")
        self.assertEqual(caught.exception.code, "WORKDIR")

    def test_a_runner_that_writes_into_the_tree_is_detected(self) -> None:
        tmp = Path(self.enterContext(tempfile.TemporaryDirectory()))
        root, mutant = _fake_repo(tmp)
        inner = FakeRunner("kill")

        def intrusive(args, cwd: Path) -> tuple[int, str]:
            (root / "src" / "modules" / "Extra.sol").write_text("// changed\n", encoding="utf-8")
            return inner(args, cwd)

        with self.assertRaises(campaign.cli.ToolError) as caught:
            campaign.run_campaign(root, [mutant], intrusive, workdir_parent=tmp)
        self.assertEqual(caught.exception.code, "WORKTREE_CHANGED")

    def test_report_is_deterministic(self) -> None:
        first, _, _ = self._run(FakeRunner("kill"))
        second, _, _ = self._run(FakeRunner("kill"))
        a = json.dumps(campaign.report(first), sort_keys=True)
        self.assertEqual(a, json.dumps(campaign.report(second), sort_keys=True))
        self.assertEqual(campaign.report(first)["kill_rate"], "1/1")
        self.assertNotIn("scope", campaign.report(first))
        self.assertEqual(campaign.report(first, scope="core")["scope"], "core")


class CliTest(unittest.TestCase):
    def _main(self, argv: list[str]) -> tuple[int, str, str]:
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = campaign.main(argv)
        return code, out.getvalue(), err.getvalue()

    def test_check_catalog(self) -> None:
        code, out, _ = self._main(["--check-catalog"])
        self.assertEqual(code, 0)
        self.assertIn(f"OK {len(campaign.CATALOG)} mutants in catalog", out)

    def test_check_catalog_scopes_and_only(self) -> None:
        for scope, mutants in (
            ("modules", campaign.CATALOG),
            ("core", campaign.CORE_CATALOG),
            ("upgrades", campaign.UPGRADE_CATALOG),
            ("all", campaign.ALL_MUTANTS),
        ):
            with self.subTest(scope=scope):
                self.assertIs(campaign.catalog_for_scope(scope), mutants)
                args = ["--check-catalog", "--scope", scope]
                code, out, err = self._main(args)
                self.assertEqual((code, out, err), (0, f"{campaign.TOOL}: OK {len(mutants)} mutants in catalog\n", ""))
                for catalog in (campaign.CATALOG, campaign.CORE_CATALOG, campaign.UPGRADE_CATALOG):
                    with self.subTest(scope=scope, mutant=catalog[0].mutant_id):
                        mutant = catalog[0]
                        code, out, err = self._main([*args, "--only", mutant.mutant_id])
                        if mutant in mutants:
                            self.assertEqual((code, out, err), (0, f"{campaign.TOOL}: OK 1 mutants in catalog\n", ""))
                        else:
                            self.assertEqual(code, 2)
                            self.assertIn("UNKNOWN_MUTANT", err)

    def test_check_catalog_rejects_bad_scope_and_source_paths(self) -> None:
        code, _, err = self._main(["--check-catalog", "--scope", "other"])
        self.assertEqual(code, 2)
        self.assertIn("USAGE", err)
        with self.assertRaises(campaign.cli.ToolError):
            campaign.catalog_for_scope("other")
        for path in ("src/other/Guard.sol", "src/modules/../Guard.sol", "test/Guard.sol", campaign.CATALOG[0].path):
            with self.subTest(path=path):
                mutant = dataclasses.replace(campaign.CATALOG[0], path=path)
                with patch.object(campaign, "catalog_for_scope", return_value=(mutant,)):
                    code, _, err = self._main(["--check-catalog", "--scope", "core"])
                self.assertEqual(code, 1)
                self.assertIn(f"path {path} is outside the allowed Solidity source directories", err)

    def test_unknown_mutant_and_bad_arguments(self) -> None:
        code, _, err = self._main(["--check-catalog", "--only", "no-such-mutant"])
        self.assertEqual(code, 2)
        self.assertIn("UNKNOWN_MUTANT", err)
        code, _, err = self._main(["--bogus"])
        self.assertEqual(code, 2)
        self.assertIn("USAGE", err)
        code, _, _ = self._main(["--timeout", "0"])
        self.assertEqual(code, 2)

    def test_missing_forge(self) -> None:
        code, _, err = self._main(["--forge", "definitely-not-a-forge-binary"])
        self.assertEqual(code, 2)
        self.assertIn("FORGE_MISSING", err)


if __name__ == "__main__":
    unittest.main()
