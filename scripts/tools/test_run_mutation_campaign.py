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
from pathlib import Path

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
        self.assertEqual(campaign.validate_catalog(campaign.cli.REPO_ROOT, campaign.CATALOG), [])

    def test_catalog_covers_the_required_guards_and_every_module(self) -> None:
        ids = [m.mutant_id for m in campaign.CATALOG]
        for family in ("freeze", "gas-hash", "allowlist", "nonzero-key-id", "duplicate-batch"):
            self.assertTrue(any(family in mutant_id for mutant_id in ids), family)
        modules = {
            path.relative_to(campaign.cli.REPO_ROOT).as_posix()
            for path in (campaign.cli.REPO_ROOT / "src" / "modules").glob("*.sol")
        }
        self.assertTrue(modules)
        self.assertLessEqual(modules, {m.path for m in campaign.CATALOG})

    def test_every_mutant_changes_exactly_one_line(self) -> None:
        for m in campaign.CATALOG:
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
                dataclasses.replace(good, path="src/Guard.sol"),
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
