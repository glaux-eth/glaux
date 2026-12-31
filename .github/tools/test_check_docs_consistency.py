"""Unit and mutation tests for the documentation consistency gate."""

from __future__ import annotations

import io
import json
import tempfile
import unittest
from contextlib import redirect_stderr
from pathlib import Path

import check_docs_consistency as gate

REPO_ROOT = Path(__file__).resolve().parents[2]
CHANGELOG_FOOTER = (
    "[Unreleased]: https://example.com/glaux/compare/v0.1.1...HEAD\n"
    "[0.1.1]: https://example.com/glaux/releases/tag/v0.1.1\n"
)
# Technical guides in the fixture. None of them carries a release banner.
FIXTURE_GUIDES = (
    "docs/overview.md",
    "docs/concepts.md",
    "docs/primitives.md",
    "docs/keys-and-signatures.md",
    "docs/multichain.md",
    "docs/post-quantum.md",
    "docs/threat-model.md",
    "docs/client-guidance.md",
    "docs/whitepaper.md",
    "docs/milestones.md",
    "docs/faq.md",
    "docs/recovery-walkthrough.md",
    "docs/evidence.md",
    "docs/spec/README.md",
)
SECURITY_LINK = "[SECURITY.md](SECURITY.md)"
EVIDENCE_LINK = "[docs/evidence.md](docs/evidence.md)"
README_STATUS = (
    "glaux `v0.1.1` is a reference implementation for testing. An independent external security audit and "
    "network qualification are pending; do not use this candidate to hold real funds. See "
    f"{SECURITY_LINK} for disclosure and {EVIDENCE_LINK} for deployment and verification records."
)
SECURITY_TEXT = (
    "# Security Policy\n\n"
    "Report issues to [glaux-eth@protonmail.com](mailto:glaux-eth@protonmail.com).\n\n"
    "## Supported versions\n\n"
    "| Version | Supported |\n|---|---|\n| `v0.1.1` | Yes |\n\n"
    "## Audit status and mainnet policy\n\n"
    "No external audit has been performed yet. Do not use glaux to hold real funds until the audit and "
    "network qualification are complete.\n"
)
COMPARISON_TEXT = (
    "# Comparison\n\n"
    "glaux is evaluated here as a reference candidate. Audit status is tracked in "
    "[README.md#status](../README.md#status).\n"
)


def _append_release_notes(path: Path, notes: str) -> None:
    body, footer = path.read_text(encoding="utf-8").split("[Unreleased]:", 1)
    path.write_text(body + notes + "\n[Unreleased]:" + footer, encoding="utf-8")


def _write_clean_fixture(root: Path) -> None:
    """Create a minimal repository fixture that passes every check cleanly."""
    (root / "docs" / "spec").mkdir(parents=True)
    (root / "CHANGELOG.md").write_text(
        "# Changelog\n\n## [0.1.1] - 2026-12-03\n\n"
        "Aligned [Specification §5.1](docs/spec/spec-part-01.md#12-requirements).\n\n"
        + CHANGELOG_FOOTER,
        encoding="utf-8",
    )
    (root / "codehash.lock").write_text(
        json.dumps({"contracts": [{"name": "GlauxAccount", "canonical": False}]}),
        encoding="utf-8",
    )
    for extra in ("BUILDING.md", "CONTRIBUTING.md"):
        (root / extra).write_text(f"# {extra}\n", encoding="utf-8")

    readme_lines = [
        "# glaux",
        "",
        "## Status",
        "",
        README_STATUS,
        "",
        "## Build",
        "",
        "Constructors pin `COLD_HASH` and `CHECKS_HASH`. CI excludes 540 Prague and 615 Osaka methods.",
        "",
        "Everyday pair A+B and independent exit pair C+D share equal authority.",
        "Two keys usable from one unlocked device form a single compromise domain.",
        "Changes deliver immediately or deferred via `updateAndSpend`.",
        "Given the account address or `BirthSegment`, recovery rebuilds state.",
        "",
        "## Documentation",
        "",
        "- [BUILDING.md](BUILDING.md)",
        "- [CONTRIBUTING.md](CONTRIBUTING.md)",
        "- [SECURITY.md](SECURITY.md)",
        "- [docs/licences.md](docs/licences.md)",
        "- [docs/threat-model.md](docs/threat-model.md)",
        "- [docs/recovery-walkthrough.md](docs/recovery-walkthrough.md)",
        "- [docs/evidence.md](docs/evidence.md)",
        "- [docs/client-guidance.md](docs/client-guidance.md)",
        "- [docs/comparison.md](docs/comparison.md)",
        "- [docs/milestones.md](docs/milestones.md)",
        "- [docs/faq.md](docs/faq.md)",
        "",
        "Contact: glaux-eth@protonmail.com — Author: [@bernalli](https://github.com/bernalli)",
    ]
    (root / "README.md").write_text("\n".join(readme_lines) + "\n", encoding="utf-8")
    (root / "SECURITY.md").write_text(SECURITY_TEXT, encoding="utf-8")
    (root / "docs/comparison.md").write_text(COMPARISON_TEXT, encoding="utf-8")

    for rel in FIXTURE_GUIDES:
        (root / rel).write_text("# Doc\n\nThe guide opens with its technical subject.\n", encoding="utf-8")

    for rel in ("README.md", "docs/overview.md", "docs/client-guidance.md", "docs/recovery-walkthrough.md"):
        with (root / rel).open("a", encoding="utf-8") as page:
            page.write("Without the account address or BirthSegment, discovery requires a full-chain topic0 scan.\n")
    (root / "docs/licences.md").write_text("# Licences\n\nMIT.\n", encoding="utf-8")
    (root / "docs/glossary.md").write_text(
        "# Glossary\n\n## R\n\n### Reference implementation\n\nCode published to show and test the design.\n",
        encoding="utf-8",
    )
    spec_lines = ["# Part 01", "", "### 1.2 Requirements", ""]
    spec_lines.append(
        "2. 3 or 4 seats at creation, each with a birth proof. Use `ADD` later with two signatures and incoming proof."
    )
    (root / "docs/spec/spec-part-01.md").write_text("\n".join(spec_lines) + "\n", encoding="utf-8")


def _codes(root: Path) -> list[tuple[str, str]]:
    return [(f.code, f.path) for f in gate.check_repo(root)]


class DocsConsistencyGateTests(unittest.TestCase):
    def test_clean_fixture_passes_with_zero_findings(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _write_clean_fixture(root)
            self.assertEqual(gate.check_repo(root), [])

    def test_changelog_requires_https_release_links_in_footer(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _write_clean_fixture(root)
            path = root / "CHANGELOG.md"
            body = path.read_text(encoding="utf-8").removesuffix(CHANGELOG_FOOTER)
            body += "## [0.1.0] - 2026-12-01\n\nEarlier release notes.\n\n"
            old_ref = "[0.1.0]: https://example.com/glaux/releases/tag/v0.1.0\n"
            for prefix, suffix in (
                ("", ""),
                ("", old_ref.replace("https:", "http:")),
                (old_ref + "\n", ""),
                ("", "```md\n" + old_ref + "```\n"),
                ("", old_ref + "\nMore notes after the footer.\n"),
                (old_ref + "\n", old_ref),
            ):
                with self.subTest(prefix=prefix, suffix=suffix):
                    path.write_text(prefix + body + CHANGELOG_FOOTER + suffix, encoding="utf-8")
                    findings = gate.check_repo(root)
                    self.assertEqual([(f.code, f.path) for f in findings], [("CHANGELOG_LINKS", "CHANGELOG.md")])
                    self.assertIn("[0.1.0]", findings[0].message)
            path.write_text(body + CHANGELOG_FOOTER + old_ref, encoding="utf-8")
            self.assertEqual(gate.check_repo(root), [])

    def test_changelog_unreleased_must_compare_latest_release_to_head(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _write_clean_fixture(root)
            path = root / "CHANGELOG.md"
            original = path.read_text(encoding="utf-8")
            expected = "compare/v0.1.1...HEAD"
            for target in ("compare/v0.1.0...HEAD", "compare/v0.1.1...main", "tags/v0.1.1", "tags?next=" + expected):
                with self.subTest(target=target):
                    path.write_text(original.replace(expected, target), encoding="utf-8")
                    findings = gate.check_repo(root)
                    self.assertEqual([(f.code, f.path) for f in findings], [("CHANGELOG_LINKS", "CHANGELOG.md")])
                    self.assertIn(expected, findings[0].message)
            lines = original.splitlines(keepends=True)
            path.write_text("".join(line for line in lines if not line.startswith("[Unreleased]:")), encoding="utf-8")
            self.assertEqual([f.code for f in gate.check_repo(root)], ["CHANGELOG_LINKS"])

    # --- Release status: README.md#status, SECURITY.md and the comparison link ---

    def test_banner_free_technical_guides_pass(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _write_clean_fixture(root)
            for rel in ("docs/new-benchmark.md", "docs/spec/spec-part-02.md"):
                (root / rel).write_text(
                    "# Benchmark\n\nThe verifier proves a hash preimage and can disclose its witness.\n"
                    "Gas excludes transaction intrinsic cost.\n",
                    encoding="utf-8",
                )
            self.assertEqual(gate.check_repo(root), [])

    def test_rejects_release_banner_in_any_guide(self) -> None:
        for rel in ("docs/faq.md", "docs/spec/spec-part-02.md", "docs/new-benchmark.md"):
            for banner in (
                "> **Status.** Release `v0.1.1` is an unbroadcast candidate. Do not use real funds.",
                "> **Status:** glaux is a reference implementation.",
                "  > **Status** — Release `v0.1.1` runs in the local test bench only.",
            ):
                with self.subTest(rel=rel, banner=banner):
                    with tempfile.TemporaryDirectory() as tmp:
                        root = Path(tmp)
                        _write_clean_fixture(root)
                        page = root / rel
                        page.write_text("# Guide\n\n" + banner + "\n\nTechnical subject.\n", encoding="utf-8")
                        findings = gate.check_repo(root)
                        self.assertEqual([(f.code, f.path, f.line) for f in findings], [("STATUS_BANNER", rel, 3)])

    def test_status_banner_rule_ignores_code_fences_and_point_of_use_status_lines(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _write_clean_fixture(root)
            page = root / "docs/primitives.md"
            page.write_text(
                "# Primitives\n\n**Status.** Implemented since `v0.1.0`.\n\n"
                "```markdown\n> **Status.** example banner inside a fence\n```\n",
                encoding="utf-8",
            )
            sdk = root / "sdk/README.md"
            sdk.parent.mkdir()
            sdk.write_text("> **Status.** The SDK README is outside docs/.\n", encoding="utf-8")
            self.assertEqual(gate.check_repo(root), [])

    def test_rejects_stale_release_in_readme_status(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _write_clean_fixture(root)
            readme = root / "README.md"
            clean = readme.read_text(encoding="utf-8")
            for stale in (
                clean.replace("glaux `v0.1.1` is", "glaux `v0.1.0` is"),
                clean.replace("glaux `v0.1.1` is", "glaux `v0.1.1-rc.1` is"),
                clean.replace("glaux `v0.1.1` is", "glaux (since `v0.1.0`, now `v0.1.1`) is"),
                clean.replace("glaux `v0.1.1` is", "glaux is"),
            ):
                with self.subTest(stale=stale.splitlines()[4]):
                    readme.write_text(stale, encoding="utf-8")
                    findings = gate.check_repo(root)
                    self.assertEqual(
                        [(f.code, f.path, f.line) for f in findings], [("STATUS_VERSION_DRIFT", "README.md", 3)]
                    )
                    self.assertIn("v0.1.1", findings[0].message)

    def test_readme_status_follows_latest_changelog_release(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _write_clean_fixture(root)
            (root / "CHANGELOG.md").write_text(
                "# Changelog\n\n## [Unreleased]\n\n## [0.1.2] - 2026-12-06\n\nRelease notes.\n\n"
                + CHANGELOG_FOOTER.replace("0.1.1", "0.1.2"),
                encoding="utf-8",
            )
            self.assertEqual(_codes(root), [("STATUS_VERSION_DRIFT", "README.md")])
            readme = root / "README.md"
            readme.write_text(readme.read_text(encoding="utf-8").replace("v0.1.1", "v0.1.2"), encoding="utf-8")
            self.assertEqual(gate.check_repo(root), [])
            faq = root / "docs/faq.md"
            stale_section = "\n- **What `v0.1.1` contains:** the core contracts.\n"
            faq.write_text(faq.read_text() + stale_section, encoding="utf-8")
            findings = gate.check_repo(root)
            self.assertEqual([(f.code, f.path) for f in findings], [("STATUS_VERSION_DRIFT", "docs/faq.md")])
            self.assertIn("v0.1.1", findings[0].message)

    def test_readme_status_must_link_security_and_evidence(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _write_clean_fixture(root)
            readme = root / "README.md"
            clean = readme.read_text(encoding="utf-8")
            for link, target in ((SECURITY_LINK, "SECURITY.md"), (EVIDENCE_LINK, "docs/evidence.md")):
                with self.subTest(target=target):
                    # The same link elsewhere in README.md does not satisfy the Status section.
                    readme.write_text(clean.replace(link, target, 1), encoding="utf-8")
                    findings = gate.check_repo(root)
                    self.assertEqual([(f.code, f.path) for f in findings], [("README_STATUS_LINK", "README.md")])
                    self.assertIn(target, findings[0].message)
            anchored = clean.replace("(SECURITY.md)", "(./SECURITY.md#reporting)", 1)
            readme.write_text(anchored, encoding="utf-8")
            (root / "SECURITY.md").write_text(SECURITY_TEXT + "\n## Reporting\n", encoding="utf-8")
            self.assertEqual(gate.check_repo(root), [])

    def test_readme_requires_status_section(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _write_clean_fixture(root)
            readme = root / "README.md"
            clean = readme.read_text(encoding="utf-8")
            for broken in (
                clean.replace("## Status\n", "## Release status\n"),
                clean.replace("## Status\n", "### Status\n"),
                clean.replace("## Status\n", "```text\n## Status\n```\n"),
            ):
                with self.subTest(heading=broken.splitlines()[2]):
                    readme.write_text(broken, encoding="utf-8")
                    codes = [f.code for f in gate.check_repo(root) if f.path == "README.md"]
                    self.assertIn("README_STATUS", codes)

    def test_readme_status_requires_calm_audit_and_funds_note_when_non_canonical(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _write_clean_fixture(root)
            readme = root / "README.md"
            clean = readme.read_text(encoding="utf-8")
            for broken in (
                clean.replace("do not use this candidate to hold real funds", "use test funds"),
                clean.replace("security audit and network", "security review and network"),
                clean.replace("do not use", "use"),
            ):
                with self.subTest(status=broken.splitlines()[4]):
                    readme.write_text(broken, encoding="utf-8")
                    self.assertEqual(_codes(root), [("README_STATUS_DISCLOSURE", "README.md")])
            # A note moved into a later section does not count.
            moved = clean.replace(README_STATUS, f"glaux `v0.1.1`. See {SECURITY_LINK} and {EVIDENCE_LINK}.")
            later_note = "\n## Notes\n\nThe audit is pending. Do not hold real funds.\n"
            readme.write_text(moved + later_note, encoding="utf-8")
            self.assertEqual(_codes(root), [("README_STATUS_DISCLOSURE", "README.md")])
            # Once every lock entry is canonical, the warning is no longer required.
            (root / "codehash.lock").write_text(
                json.dumps({"contracts": [{"name": "GlauxAccount", "canonical": True}]}), encoding="utf-8"
            )
            self.assertEqual(gate.check_repo(root), [])

    def test_security_policy_keeps_contact_and_one_audit_policy(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _write_clean_fixture(root)
            policy = root / "SECURITY.md"
            cases = (
                SECURITY_TEXT.replace("glaux-eth@protonmail.com", "security@example.com"),
                SECURITY_TEXT.replace("## Audit status and mainnet policy", "## Policy"),
                SECURITY_TEXT.replace("Do not use glaux to hold real funds", "Use glaux with real funds"),
                SECURITY_TEXT.replace("| `v0.1.1` | Yes |", "| `v0.1.1` | Unaudited; do not use real funds | Yes |"),
                "Do not use the candidate to hold real funds.\n\n" + SECURITY_TEXT,
            )
            for text in cases:
                with self.subTest(text=text[:60]):
                    policy.write_text(text, encoding="utf-8")
                    self.assertEqual(_codes(root), [("SECURITY_POLICY", "SECURITY.md")])
            policy.unlink()
            self.assertIn(("MISSING_DOC", "SECURITY.md"), _codes(root))

    def test_comparison_must_link_back_to_readme_status(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _write_clean_fixture(root)
            comparison = root / "docs/comparison.md"
            comparison.write_text(COMPARISON_TEXT.replace("../README.md#status", "../README.md"), encoding="utf-8")
            self.assertEqual(_codes(root), [("COMPARISON_STATUS_LINK", "docs/comparison.md")])
            comparison.write_text(
                COMPARISON_TEXT.replace("[README.md#status](../README.md#status)", "`../README.md#status`"),
                encoding="utf-8",
            )
            self.assertEqual(_codes(root), [("COMPARISON_STATUS_LINK", "docs/comparison.md")])
            comparison.write_text(COMPARISON_TEXT.replace("#status", "#state"), encoding="utf-8")
            self.assertEqual(
                sorted(_codes(root)),
                [("BROKEN_ANCHOR", "docs/comparison.md"), ("COMPARISON_STATUS_LINK", "docs/comparison.md")],
            )
            comparison.unlink()
            self.assertIn(("MISSING_DOC", "docs/comparison.md"), _codes(root))

    def test_readme_status_anchor_must_resolve(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _write_clean_fixture(root)
            readme = root / "README.md"
            readme.write_text(readme.read_text(encoding="utf-8").replace("## Status\n", "## Status today\n"))
            codes = _codes(root)
            self.assertIn(("README_STATUS", "README.md"), codes)
            self.assertIn(("BROKEN_ANCHOR", "docs/comparison.md"), codes)

    # --- Link, path, leak and regression checks ---

    def test_rejects_broken_relative_link_and_broken_anchor(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _write_clean_fixture(root)
            (root / "docs/faq.md").write_text(
                (root / "docs/faq.md").read_text(encoding="utf-8")
                + "\nSee [missing](no-such-file.md) and [bad anchor](overview.md#nope).\n",
                encoding="utf-8",
            )
            codes = {f.code for f in gate.check_repo(root)}
            self.assertIn("BROKEN_LINK", codes)
            self.assertIn("BROKEN_ANCHOR", codes)

    def test_rejects_unlinked_spec_ref_outside_code_but_allows_code(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _write_clean_fixture(root)
            (root / "docs/overview.md").write_text(
                (root / "docs/overview.md").read_text(encoding="utf-8")
                + "\nInline `§5.1` is ok.\n\n```text\n§5.2\n```\n",
                encoding="utf-8",
            )
            self.assertEqual(gate.check_repo(root), [])

            (root / "docs/overview.md").write_text(
                (root / "docs/overview.md").read_text(encoding="utf-8") + "\nSee §5.3 for details.\n",
                encoding="utf-8",
            )
            codes = {f.code for f in gate.check_repo(root)}
            self.assertIn("UNLINKED_SPEC_REF", codes)

    def test_rejects_forbidden_internal_ids(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _write_clean_fixture(root)
            leaked_decision = "D-" + "123"
            leaked_id = "ADR-" + "0003"
            (root / "docs/overview.md").write_text(
                (root / "docs/overview.md").read_text(encoding="utf-8")
                + f"\nHistory: {leaked_decision} and {leaked_id}.\n",
                encoding="utf-8",
            )
            leaks = [f for f in gate.check_repo(root) if f.code == "FORBIDDEN_INTERNAL_LEAK"]
            self.assertGreaterEqual(len(leaks), 2)

    def test_rejects_three_only_creation_regression(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _write_clean_fixture(root)
            (root / "docs/faq.md").write_text(
                (root / "docs/faq.md").read_text(encoding="utf-8") + "\n### How should I choose my three keys?\n",
                encoding="utf-8",
            )
            codes = {f.code for f in gate.check_repo(root)}
            self.assertIn("FACTUAL_REGRESSION", codes)

    def test_rejects_unqualified_chain_data_alone_recovery(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _write_clean_fixture(root)
            (root / "docs/multichain.md").write_text(
                (root / "docs/multichain.md").read_text(encoding="utf-8")
                + "\nAny client can recover the account state from chain data alone.\n",
                encoding="utf-8",
            )
            codes = {f.code for f in gate.check_repo(root)}
            self.assertIn("FACTUAL_REGRESSION", codes)

    def test_rejects_missing_mandatory_readme_disclosure(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _write_clean_fixture(root)
            readme = (root / "README.md").read_text(encoding="utf-8").replace("COLD_HASH", "LOCAL_HASH")
            (root / "README.md").write_text(readme, encoding="utf-8")
            codes = {f.code for f in gate.check_repo(root)}
            self.assertIn("README_MANDATORY_DISCLOSURE", codes)

    def test_code_labels_are_links_but_examples_are_not(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            page = root / "example.md"
            page.write_text(
                "# A_heading\n[`anchor`](#a_heading) and [`bad`](#L1-L2)\n"
                "[`path`](missing.md) and `[example](absent.md)`\n"
            )
            self.assertEqual(
                [(f.code, f.line) for f in gate._check_links_and_spec_refs(root, [page])],
                [("BROKEN_ANCHOR", 2), ("BROKEN_LINK", 3)],
            )

    def test_heading_ids_keep_code_underscores_and_avoid_slug_collisions(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            page = Path(tmp) / "anchors.md"
            page.write_text("# _Text_ and `__init__`\n# X\n# X-1\n# X\n")
            self.assertEqual(gate._collect_headings(page), {"text-and-__init__", "x", "x-1", "x-2"})

    def test_rejects_each_internal_id_and_private_process_marker(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            page = root / "public.md"
            for leak in (
                "D-" + "1",
                "F-" + "7",
                "ADR-" + "42",
                "F-SEC" + "3",
                "review_" + "pack",
                "/".join(("", "Users", "example", "project")),
                "/".join(("", "home", "example", "project")),
                f"{gate._AI_NAMES[2]} reviewed the release",
            ):
                with self.subTest(leak=leak):
                    page.write_text(leak)
                    self.assertTrue(gate._check_leaks(root, [page]))
            workflow = root / ".github/workflows/ci.yml"
            workflow.parent.mkdir(parents=True)
            workflow.write_text(f"# {gate._AI_NAMES[3]} reviewed this job")
            self.assertTrue(any(f.path.endswith("ci.yml") for f in gate._check_leaks(root, [])))

    def test_leak_scan_covers_every_workflow_file(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            workflows = root / ".github/workflows"
            workflows.mkdir(parents=True)
            (workflows / "ci.yml").write_text("name: CI\n")
            (workflows / "release.yaml").write_text("# " + "Clau" + "de drafted this job\n")
            (workflows / "notes.txt").write_text("Co" + "dex\n")
            self.assertEqual({f.path for f in gate._check_leaks(root, [])}, {".github/workflows/release.yaml"})

    def test_recovery_entry_points_explain_unknown_address_scan(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _write_clean_fixture(root)
            for rel in ("README.md", "docs/overview.md", "docs/client-guidance.md", "docs/recovery-walkthrough.md"):
                page = root / rel
                original = page.read_text()
                for claim in ("indexed key lookup", "address-filtered topic0 scan"):
                    with self.subTest(page=rel, claim=claim):
                        page.write_text(original.replace("full-chain topic0 scan", claim))
                        findings = gate._check_factual_regressions(root)
                        self.assertEqual([(f.path, f.code) for f in findings], [(rel, "FACTUAL_REGRESSION")])
                page.write_text(original)

    def test_review_attribution_is_rejected_in_public_docs(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _write_clean_fixture(root)
            for rel in ("README.md", "CHANGELOG.md"):
                with self.subTest(path=rel):
                    page = root / rel
                    page.write_text(page.read_text() + "\n" + gate.ATTRIBUTION + "\n")
                    findings = gate._check_leaks(root, [page])
                    self.assertEqual([(f.path, f.code) for f in findings], [(rel, "FORBIDDEN_INTERNAL_LEAK")])

    def test_glossary_requires_letter_sections_and_unique_matching_terms(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _write_clean_fixture(root)
            page = root / "docs/glossary.md"
            clean = page.read_text()
            for extra in (
                "## R",
                "### I",
                "## Key slot",
                "### Reference implementation",
                "### Key slot",
                "#### Recovery",
                "## K\n### Key slot\n### KEY SLOT",
            ):
                with self.subTest(extra=extra):
                    page.write_text(clean + "\n" + extra + "\n")
                    self.assertTrue(any(f.code == "GLOSSARY_STRUCTURE" for f in gate.check_repo(root)))

    def test_fourth_key_rule_must_be_in_the_seat_requirement(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _write_clean_fixture(root)
            page = root / "docs/spec/spec-part-01.md"
            clean = page.read_text()
            self.assertFalse(gate._check_factual_regressions(root))
            page.write_text("\n" * 60 + clean.replace("2. 3 or 4", "4. 3 or 4").replace("Use `ADD`", "\n   Use `ADD`"))
            self.assertFalse(gate._check_factual_regressions(root))
            for bad in (
                clean.replace("3 or 4", "3"),
                clean.replace("`ADD`", "addition"),
                clean.replace("two signatures", "one signature"),
                clean.replace("incoming proof", "approval"),
                clean.replace("birth proof", "vote"),
                clean.replace("later", "at birth"),
            ):
                page.write_text(bad + "\n3. ADD after creation.\n")
                self.assertTrue(any(f.path.endswith("spec-part-01.md") for f in gate.check_repo(root)))

    def test_creation_and_add_claims_in_concepts_and_primitives(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _write_clean_fixture(root)
            for name, claim in (
                ("concepts", "An account starts with three keys and can add a fourth."),
                ("primitives", "The fourth slot never activates without two valid current signatures."),
            ):
                page = root / f"docs/{name}.md"
                page.write_text(page.read_text() + claim)
                self.assertTrue(any(f.path == f"docs/{name}.md" for f in gate._check_factual_regressions(root)))

    def test_missing_glossary(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _write_clean_fixture(root)
            (root / "docs/glossary.md").unlink()
            self.assertTrue(
                any(f.path == "docs/glossary.md" and f.code == "MISSING_DOC" for f in gate.check_repo(root))
            )

    def test_competitor_names_rejected_on_entry_pages_and_allowed_in_comparison(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _write_clean_fixture(root)
            names = (
                "Safe", "Coinbase", "ZeroDev", "Biconomy", "Nexus", "Argent", "Ready", "Fuse", "Squads",
                "Sequence", "MetaMask", "Zengo", "Privy", "Fireblocks", "Candide", "Ambire", "Clave",
                "thirdweb", "Etherspot", "Alchemy", "OpenZeppelin", "Porto", "Daimo", "Turnkey",
                "Rhinestone", "Abstract Global Wallet",
            )
            comparison = root / "docs/comparison.md"
            comparison.write_text(comparison.read_text() + ", ".join(names))
            for rel in ("README.md", "docs/overview.md"):
                page = root / rel
                clean = (
                    page.read_text()
                    + "\nSafeguards and `SafeERC20` are ready for a test sequence (https://example.com/safe).\n"
                )
                page.write_text(clean)
                self.assertEqual(gate.check_repo(root), [])
                page.write_text(
                    clean + "\n".join(names) + "\n[**MetaMask**](https://example.com)\n"
                    + "`COINBASE`\n[multisig](https://app.safe.global/welcome)\nAbstract Global\nWallet\n"
                )
                start = clean.count("\n") + 1
                self.assertEqual(
                    [(f.code, f.path, f.line) for f in gate.check_repo(root)],
                    [("COMPETITOR_NAME", rel, start + i) for i in range(len(names) + 4)],
                )
                page.write_text(clean)

    def test_rejects_first_person_plural_author_voice_in_prose(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _write_clean_fixture(root)
            for phrase in (
                "We designed glaux.",
                "To our knowledge, no other account.",
                "The choice is ours.",
                "A reminder to ourselves.",
                "Contact [Us](https://example.com).",
            ):
                with self.subTest(phrase=phrase):
                    page = root / "docs/whitepaper.md"
                    page.write_text("# Whitepaper\n\n" + phrase + "\n", encoding="utf-8")
                    codes = {f.code for f in gate.check_repo(root) if f.path == "docs/whitepaper.md"}
                    self.assertIn("AUTHOR_VOICE", codes)

    def test_allows_author_voice_tokens_inside_code_and_urls(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _write_clean_fixture(root)
            page = root / "docs/whitepaper.md"
            page.write_text(
                page.read_text(encoding="utf-8")
                + "\nInline `we` and `our` are allowed, as is [guide](https://example.com/our-we-page) "
                + "and https://example.com/ourselves. Inline `US` and [guide](https://example.com/en-us/).\n"
                + "\n```text\nWe and our inside a code fence.\n```\n~~~\nContact us.\n~~~\n"
                + "[guide][US]\n\n[us]: docs/us/our.md\n",
                encoding="utf-8",
            )
            self.assertEqual(gate.check_repo(root), [])

    def test_author_voice_in_root_spec_and_sdk_link_labels(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _write_clean_fixture(root)
            (root / "sdk").mkdir()
            paths = ["BUILDING.md", "docs/spec/spec-part-01.md", "sdk/README.md"]
            for rel in paths:
                with (root / rel).open("a") as page:
                    page.write("\n[Contact US](https://example.com/our) or _we_ can help.\n")
            self.assertEqual(
                [(f.code, f.path) for f in gate.check_repo(root)],
                [("AUTHOR_VOICE", rel) for rel in paths for _ in range(2)],
            )

    def test_rejects_broken_backticked_repo_code_paths(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _write_clean_fixture(root)
            (root / "scripts/oracle").mkdir(parents=True)
            (root / "scripts/oracle/gen_vectors.py").write_text("# ok\n", encoding="utf-8")
            (root / "BUILDING.md").write_text(
                "# Building\n\nValid `scripts/oracle/gen_vectors.py`.\n"
                "Broken `scripts/oracle/parity_gate.py`.\n"
                "Inline command `pytest scripts/oracle/missing_inline.py`.\n\n"
                "```sh\n# `scripts/oracle/ignored_in_fence.py`\n```\n",
                encoding="utf-8",
            )
            findings = [f for f in gate.check_repo(root) if f.code == "BROKEN_CODE_PATH"]
            self.assertEqual([(f.path, f.line) for f in findings], [("BUILDING.md", 4), ("BUILDING.md", 5)])

    def test_checks_sdk_and_deploy_paths_in_prose_and_commands(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _write_clean_fixture(root)
            for rel in ("sdk/src/index.ts", "deploy/glaux-candidate.json"):
                path = root / rel
                path.parent.mkdir(parents=True)
                path.touch()
            page = root / "BUILDING.md"
            text = "# Building\n\nSee `sdk/src/index.ts` and run `tool --manifest deploy/glaux-candidate.json`.\n"
            page.write_text(text, encoding="utf-8")
            self.assertEqual(gate.check_repo(root), [])
            broken = text.replace("index.ts", "missing.ts").replace("candidate.json", "missing.json")
            page.write_text(broken, encoding="utf-8")
            findings = gate.check_repo(root)
            self.assertEqual([(f.code, f.path, f.line) for f in findings], [("BROKEN_CODE_PATH", "BUILDING.md", 3)] * 2)
            self.assertIn("sdk/src/missing.ts", findings[0].message)
            self.assertIn("deploy/glaux-missing.json", findings[1].message)

    def test_rejects_building_ci_filter_drift(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _write_clean_fixture(root)
            wf = root / ".github/workflows"
            wf.mkdir(parents=True)
            (wf / "ci.yml").write_text(
                'name: CI\n# --no-match-path \'commented/out/*\'\n'
                'run: forge test --no-match-path="test/pqb/*" --no-match-contract \'^(A|B)$\'\n',
                encoding="utf-8",
            )
            (root / "BUILDING.md").write_text(
                "# Building\nProse mentions --no-match-test 'ignored'\n"
                "```sh\nforge test --no-match-path 'test/pqb/*' --no-match-contract '^(A|B)$'\n```\n",
                encoding="utf-8",
            )
            self.assertEqual(gate.check_repo(root), [])
            (root / "BUILDING.md").write_text(
                "# Building\n```sh\nforge test --no-match-path 'test/pqb/*' --no-match-contract '^(A)$'\n```\n",
                encoding="utf-8",
            )
            self.assertIn("CI_DOC_DRIFT", {f.code for f in gate.check_repo(root)})
            (wf / "ci.yml").write_text("name: CI\nrun: forge test\n", encoding="utf-8")
            self.assertIn("CI_DOC_DRIFT", {f.code for f in gate.check_repo(root)})

    def test_rejects_each_stale_claim(self) -> None:
        cases = (
            ("docs/faq.md", "Pre-creation sign-in via ERC-6492 is not yet tested end to end."),
            ("docs/client-guidance.md", "End-to-end ERC-6492 testing remains pending."),
            ("docs/threat-model.md", "The release includes Qualified account creation with fingerprints."),
            ("docs/post-quantum.md", "It covers qualified account creation with post-quantum fingerprints."),
            (
                "docs/overview.md",
                "`GlauxChecks` also rejects an SLH verifier address equal to the software P-256 verifier address.",
            ),
            (
                "docs/whitepaper.md",
                "`GlauxChecks` also refuses an SLH verifier address equal to the software P-256 verifier address.",
            ),
            ("docs/primitives.md", "`GlauxChecks` 18,121 B (initcode 18,403 B)."),
            ("docs/spec/spec-part-01.md", "`GlauxChecks` `18,121 B` / `18,403 B`."),
            ("docs/primitives.md", "`GlauxChecks` has an initcode of `18,428 B`."),
            ("docs/spec/spec-part-01.md", "`GlauxChecks` `18,121 B` / `18,428 B`."),
            ("docs/faq.md", "`GlauxChecks` initcode is `18,428 B`."),
            ("docs/faq.md", "The `GlauxChecks` initcode size is `18,428 B`."),
            ("docs/faq.md", "`GlauxChecks` initcode is now 18,428 bytes."),
            ("docs/faq.md", "`GlauxChecks` has `18,428 B` initcode."),
            ("docs/faq.md", "| `GlauxChecks` | `18,121 B` | `18,428 B` |"),
            ("docs/faq.md", "`GlauxChecks` initcode `18,428 B`. The applicable limit is `20,685 B`."),
            ("README.md", "`GlauxChecks` runtime 18,121 B, initcode 18,403 B."),
        )
        for rel, claim in cases:
            with self.subTest(rel=rel, claim=claim):
                with tempfile.TemporaryDirectory() as tmp:
                    root = Path(tmp)
                    _write_clean_fixture(root)
                    page = root / rel
                    page.write_text(page.read_text(encoding="utf-8") + "\n" + claim + "\n", encoding="utf-8")
                    self.assertEqual([(f.code, f.path) for f in gate.check_repo(root)], [("STALE_CLAIM", rel)])

    def test_rejects_stale_upgrade_channel_claims(self) -> None:
        cases = (
            "The code-update channel, which is specified as future design.",
            "The code-update channel is a future design.",
            "The code-update channel is a future-only feature.",
            "The code upgrade channel is **inactive**.",
            "The upgrade channel is still off.",
            "`UPGRADED` remains reserved-zero.",
            "`UPGRADED` is still reserved to zero.",
            "The `UPGRADED` bit is reserved-zero.",
            "`§8` is not implemented.",
            "The code-update channel is\nnot yet implemented.",
            "The code-update\nchannel is still\nnot implemented.",
            "The code-update channel is specified but remains inactive.",
            "The implementation does not support the upgrade channel.",
            "This release does not implement core code updates.",
            "Code updates are not implemented.",
            "The code-update channel does not exist in this release.",
            "The code-update channel is not live.",
            "For the account API, the upgrade channel is inactive.",
            "There is no code-update channel.",
            "[Specification §8](spec/spec-part-01.md#12-requirements) is only a future design.",
            "The upgrade channel is not currently implemented.",
            "The upgrade channel is **not** yet available.",
            "The [upgrade channel](spec/spec-part-01.md#12-requirements) is inactive.",
            "Future-only upgrade channel.",
            "The core upgrade channel will ship in a future release.",
            "The code-update channel is planned for a future release.",
            "`SEL_UPGRADE` is marked as future design.",
            "The inactive code-update channel was excluded from the review.",
            "| Upgrade channel | Unimplemented |",
            "Routing for `UPGRADED` is absent.",
            "No module can run while it is clear (the code-update channel being off).",
            "The core upgrade channel has not shipped.",
            "Code updates have not been implemented.",
            "The upgrade channel has not yet been shipped.",
            "The code-update channel has been disabled.",
        )
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _write_clean_fixture(root)
            page = root / "docs/faq.md"
            base = page.read_text(encoding="utf-8") + "\n"
            for claim in cases:
                with self.subTest(claim=claim):
                    page.write_text(base + claim + "\n", encoding="utf-8")
                    findings = gate.check_repo(root)
                    self.assertEqual([(f.code, f.path, f.line) for f in findings], [
                        ("STALE_CLAIM", "docs/faq.md", base.count("\n") + 1),
                    ])

    def test_allows_upgrade_history_in_changelog_and_current_upgrade_docs(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _write_clean_fixture(root)
            changelog = root / "CHANGELOG.md"
            _append_release_notes(
                changelog,
                "## [0.1.0] - 2026-12-01\n\nThe code-update channel is inactive in `v0.1.0`. "
                "`UPGRADED` stays reserved-zero.\n",
            )
            changelog.write_text(
                changelog.read_text(encoding="utf-8") + "[0.1.0]: https://example.com/glaux/releases/tag/v0.1.0\n",
                encoding="utf-8",
            )
            page = root / "docs/faq.md"
            page.write_text(
                page.read_text(encoding="utf-8")
                + "\nThe upgrade channel is implemented. `UPGRADED` is clear before activation.\n"
                + "The upgrade channel routes calls to the active core. External qualification remains pending.\n"
                + "`UPGRADED` and `MODE_PQ` are set together. Other flag bits remain reserved-zero.\n"
                + "On a newly initialized account, the upgrade channel is inactive "
                "until an authorized upgrade is delivered.\n"
                + "The code-update channel is off on the selected account (`UPGRADED` clear).\n"
                + "The core upgrade channel is off by default for new accounts.\n"
                + "The upgrade channel has been implemented.\n"
                + "The code-update channel has been off on this account since deployment.\n"
                + "The core upgrade channel is inactive on accounts that have not yet been upgraded.\n"
                + "For accounts awaiting an authorized upgrade, the code-update channel is inactive.\n"
                + "Dependency upgrades are disabled by default.\n"
                + "The Foundry dependency update channel is disabled in CI.\n"
                + "The module's update channel is disabled pending qualification.\n"
                + "\n- Upgrade channel\n* Future work on a new reserve algorithm.\n"
                + "\n1. Upgrade channel\n2. Future work on a new reserve algorithm.\n"
                + "\n## Upgrade channel\nFuture work on a new reserve algorithm.\n"
                + "\nThe upgrade channel\n```text\nis off.\n```\n"
                + "\n## 8. Cost measurement method\n\n"
                + "[§8](#8-cost-measurement-method) is not implemented in the benchmark tooling.\n",
                encoding="utf-8",
            )
            self.assertEqual(gate.check_repo(root), [])

    def test_rejects_stale_claim_phrasing_and_inflection_variants(self) -> None:
        guide = "# Doc\n\nThe guide opens with its technical subject.\n"
        cases = (
            # Exact wording that the narrower patterns let through.
            (
                "docs/primitives.md",
                "ERC-6492 is designed to be compatible with ERC-6492 verifiers, with end-to-end testing pending.",
            ),
            ("docs/multichain.md", "GlauxChecks (refusing an SLH verifier address equal to it)."),
            (
                "docs/bundler-and-erc6492.md",
                "Accounts with post-quantum fingerprints remain outside ERC-6492 pre-creation sign-in "
                "until post-quantum account creation is qualified.",
            ),
            # Further inflections of the same three retired claims.
            ("docs/faq.md", "End-to-end ERC-6492 testing pending."),
            ("docs/concepts.md", "For ERC-6492 verifiers, end-to-end testing remains pending."),
            ("docs/overview.md", "`GlauxChecks` keeps rejecting an SLH verifier address equal to the fallback."),
            ("docs/threat-model.md", "The constructor Rejects an SLH verifier address equal to the fallback."),
            ("docs/post-quantum.md", "ERC-6492 stays closed until post-quantum creation is qualified."),
        )
        for rel, claim in cases:
            with self.subTest(rel=rel, claim=claim):
                with tempfile.TemporaryDirectory() as tmp:
                    root = Path(tmp)
                    _write_clean_fixture(root)
                    page = root / rel
                    base = page.read_text(encoding="utf-8") if page.is_file() else guide
                    page.write_text(base, encoding="utf-8")
                    self.assertEqual(gate.check_repo(root), [])
                    page.write_text(base + "\n" + claim + "\n", encoding="utf-8")
                    self.assertEqual([(f.code, f.path) for f in gate.check_repo(root)], [("STALE_CLAIM", rel)])

    def test_stale_claim_exemptions_are_narrow(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _write_clean_fixture(root)
            additions = {
                # Historical release notes may keep the v0.3.0 initcode and the retired constructor wording.
                "CHANGELOG.md": (
                    "- `GlauxChecks` 18,121 B (initcode 18,403 B).\n"
                    "- `GlauxChecks` refuses an SLH verifier address equal to the software P-256 verifier address.\n"
                ),
                # The evidence page records the historical v0.3.0 -> v0.4.0 initcode delta.
                "docs/evidence.md": (
                    "## Release `v0.4.0` local measurements\n\n"
                    "### Historical v0.4.0 contract sizes\n\n"
                    "| `GlauxChecks` | `18,121 B` | `18,428 B` |\n"
                    "The prior `GlauxChecks` initcode was `18,403 B`.\n"
                ),
                # The older size may appear with explicit historical context.
                "docs/overview.md": "`GlauxChecks` initcode 20,685 B (initcode 18,428 B at the prior tag).\n",
                # Fenced code blocks are not prose.
                "docs/faq.md": "```text\nERC-6492 is not yet tested end to end; qualified account creation.\n```\n",
            }
            for rel, text in additions.items():
                page = root / rel
                if rel == "CHANGELOG.md":
                    _append_release_notes(page, text)
                else:
                    page.write_text(page.read_text(encoding="utf-8") + "\n" + text, encoding="utf-8")
            self.assertEqual(gate.check_repo(root), [])

            # CHANGELOG.md is exempt from specific historical claims, with other stale-claim rules still active.
            changelog = root / "CHANGELOG.md"
            _append_release_notes(changelog, "ERC-6492 is not yet tested end to end.\n")
            self.assertEqual([(f.code, f.path) for f in gate.check_repo(root)], [("STALE_CLAIM", "CHANGELOG.md")])

    def test_rejects_stale_initcode_in_current_evidence_sections(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _write_clean_fixture(root)
            page = root / "docs/evidence.md"
            base = page.read_text(encoding="utf-8")
            page.write_text(
                base
                + "\n## v0.5.0 pre-canonical candidate\n\n"
                + "| `GlauxChecks` | 20,378 B | 4,198 B | 18,428 B | 28,403 B |\n"
                + "\n## Release `v0.4.0` local measurements\n\n"
                + "### Historical v0.4.0 contract sizes\n\n"
                + "| `GlauxChecks` | `18,121 B` | `18,428 B` |\n"
                + "\n## Current CI scope and exclusions\n\n"
                + "`GlauxChecks` initcode is `18,428 B`.\n"
                + "The filter excludes 540 from the main Prague step. Osaka filters 75 more methods (615 total).\n",
                encoding="utf-8",
            )
            self.assertEqual(
                [(f.code, f.path, f.line) for f in gate.check_repo(root)],
                [("STALE_CLAIM", "docs/evidence.md", base.count("\n") + 4),
                 ("STALE_CLAIM", "docs/evidence.md", base.count("\n") + 14)],
            )

    def test_rejects_stale_status_sections_but_allows_historical_lineage(self) -> None:
        stale_lines = (
            "- **What v0.3.0 contains:** the core contracts.",
            "- **What `v0.3.0` contains:** the core contracts.",
            "- **What is not in v0.3.0:** canonical deployments.",
            "- **What is not in `v0.3.0`:** canonical deployments.",
            "- **Status at `v0.3.0`.** Included since `v0.1.0`.",
            "Its status at tag `v0.3.0` is recorded below.",
            "The channel is inactive in `v0.3.0`.",
            "- **Limits.** Inactive in v0.3.0; future modules run via `DELEGATECALL`.",
            "Activation is off in `v0.3.0`.",
            "Activation is off through `v0.3.0`.",
            "The channel is not implemented in `v0.3.0` bytecode.",
            "The feature is not yet implemented in `v0.3.0`.",
            "The flag stays reserved-zero in `v0.3.0`.",
            "Current pre-release tag `v0.3.0` runs locally.",
            "Current pre-release tag `v0.1.1-rc.1` runs locally.",
            "The channel is absent from `v0.3.0`.",
            "Ships 10 compact selectors in `v0.3.0`.",
            "Includes 8 implemented ports in `v0.3.0`.",
            "- **What `v0.3.0` includes:** core contracts.",
        )
        for line in stale_lines:
            with self.subTest(line=line):
                with tempfile.TemporaryDirectory() as tmp:
                    root = Path(tmp)
                    _write_clean_fixture(root)
                    page = root / "docs/whitepaper.md"
                    page.write_text(page.read_text(encoding="utf-8") + "\n" + line + "\n", encoding="utf-8")
                    findings = gate.check_repo(root)
                    self.assertEqual(
                        [(f.code, f.path) for f in findings], [("STATUS_VERSION_DRIFT", "docs/whitepaper.md")]
                    )
                    self.assertIn("v0.1.1-rc.1" if "-rc.1" in line else "v0.3.0", findings[0].message)

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _write_clean_fixture(root)
            page = root / "docs/whitepaper.md"
            page.write_text(
                page.read_text(encoding="utf-8")
                + "\n- **What `v0.1.1` contains:** the core contracts, included since v0.1.0.\n"
                + "- **What is not in `v0.1.1`:** canonical deployments.\n"
                + "- **Status at `v0.1.1`.** Included since `v0.1.0`; inactive in `v0.1.1`.\n"
                + "`GlauxAccount` is `+510 B` vs `v0.3.0`; this is not the `v0.3.0` tag build.\n"
                + "There is one trade-off in v0.3.0 documented in history.\n"
                + "```markdown\n## Status at v0.3.0\n```\n"
                + "The earlier DAG predates the v0.3.0 tag build and was off before `v0.1.0`.\n"
                + "Frozen core `v0.6.0` (`d7dfcb46`). Sepolia broadcasts deployed `v0.4.0` on 2026-12-10.\n",
                encoding="utf-8",
            )
            self.assertEqual(gate.check_repo(root), [])

    def test_rejects_unreleased_latest_version_but_allows_unbroadcast_candidate(self) -> None:
        allowed = (
            "The `deploy/glaux-k1-testnet-candidate.json` candidate of `v0.1.1` is unbroadcast "
            "(`chains` empty until broadcast).\n"
            "Release `v0.1.1` holds an unbroadcast `canonical: false` candidate DAG.\n"
            "Unreleased changes since `v0.1.1` go to the changelog.\n"
            "Since `v0.1.1`, unreleased changes are tracked separately.\n"
            "`v0.1.1` is released, but the wallet is unreleased.\n"
            "The unreleased v0.1.1-rc.2 candidate has different pins.\n"
            "The unreleased `v0.1.2` line is not described here.\n"
            "```text\nunreleased v0.1.1 inside a code fence\n```\n"
        )
        rejected = (
            "On the current unreleased v0.1.1 tree, the pins bind a candidate.",
            "On the current unreleased `v0.1.1` tree, the pins bind a candidate.",
            "Unreleased, `v0.1.1` adds pins.",
            "| Unreleased `v0.1.1` candidate | none |",
            "`v0.1.1` (unreleased) candidate pins.",
            "`v0.1.1` is unreleased today.",
            "`v0.1.1` is an unreleased version.",
            "| `v0.1.1` | Unreleased |",
            "The **unreleased** release `v0.1.1` adds pins.",
        )
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _write_clean_fixture(root)
            (root / "deploy").mkdir()
            (root / "deploy/glaux-k1-testnet-candidate.json").touch()
            page = root / "docs/evidence.md"
            clean = page.read_text(encoding="utf-8") + "\n" + allowed
            page.write_text(clean, encoding="utf-8")
            changelog = root / "CHANGELOG.md"
            _append_release_notes(changelog, "Notes for the unreleased `v0.1.1` tree.\n")
            self.assertEqual(gate.check_repo(root), [])
            for line in rejected:
                with self.subTest(line=line):
                    page.write_text(clean + "\n" + line + "\n", encoding="utf-8")
                    self.assertEqual(
                        [(f.code, f.path) for f in gate.check_repo(root)],
                        [("UNRELEASED_CURRENT_VERSION", "docs/evidence.md")],
                    )

    def test_rejects_client_kit_negations_only_when_sdk_package_exists(self) -> None:
        claims = (
            "No public client kit ships in `v0.1.1`.",
            "No client kit ships here.",
            "No public client SDK ships in `v0.1.1`.",
            "The TypeScript client SDK does not ship in this release.",
            "No public client kit shipped in `v0.1.1`.",
            "The release ships without a public client kit.",
            "Release `v0.1.1` excludes a public client kit.",
            "The public client kit is outside `v0.1.1`.",
            "The [public client kit](https://github.com/glaux-eth/glaux) is outside this release.",
            "The public client kit sits in the roadmap.",
            "The client kit sits in `docs/milestones.md`.",
            "The client kit remains open.",
            "Client kit on roadmap.",
        )
        for claim in claims:
            with self.subTest(claim=claim):
                with tempfile.TemporaryDirectory() as tmp:
                    root = Path(tmp)
                    _write_clean_fixture(root)
                    page = root / "docs/milestones.md"
                    page.write_text(page.read_text(encoding="utf-8") + "\n" + claim + "\n", encoding="utf-8")
                    changelog = root / "CHANGELOG.md"
                    _append_release_notes(changelog, "- " + claim + "\n")
                    self.assertEqual(gate.check_repo(root), [])

                    (root / "sdk").mkdir()
                    (root / "sdk/package.json").write_text(
                        '{"name": "@glaux-eth/sdk", "version": "0.1.1"}\n', encoding="utf-8"
                    )
                    self.assertEqual(
                        [(f.code, f.path) for f in gate.check_repo(root)], [("STALE_CLAIM", "docs/milestones.md")]
                    )

    def test_rejects_compact_erc6492_pending_and_scans_sdk_readme(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _write_clean_fixture(root)
            (root / "docs/primitives.md").write_text(
                "# Primitives\n\n| ERC-6492 designed, end-to-end test pending |\n",
                encoding="utf-8",
            )
            (root / "sdk").mkdir()
            (root / "sdk/package.json").write_text('{"name": "@glaux-eth/sdk", "version": "0.1.1"}\n', encoding="utf-8")
            (root / "sdk/README.md").write_text(
                "# SDK\n\nThe client kit sits in `sdk/`.\nNo public client SDK here.\n",
                encoding="utf-8",
            )
            findings = {(f.code, f.path) for f in gate.check_repo(root)}
            self.assertIn(("STALE_CLAIM", "docs/primitives.md"), findings)
            self.assertIn(("STALE_CLAIM", "sdk/README.md"), findings)
            (root / "sdk/README.md").write_text("# SDK\n\nThe client kit sits in `sdk/`.\n", encoding="utf-8")
            self.assertNotIn(("STALE_CLAIM", "sdk/README.md"), {(f.code, f.path) for f in gate.check_repo(root)})

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _write_clean_fixture(root)
            (root / "sdk").mkdir()
            (root / "sdk/package.json").write_text('{"name": "@glaux-eth/sdk", "version": "0.1.1"}\n', encoding="utf-8")
            page = root / "docs/milestones.md"
            page.write_text(
                page.read_text(encoding="utf-8")
                + "\n`@glaux-eth/sdk` ships in `sdk/`; npm publication and a full end-user wallet remain open.\n"
                + "No public client SDK is published on npm yet.\n"
                + "No public client kit shipped in `v0.1.0`.\n"
                + "ERC-6492 passes locally; the hardware end-to-end test is pending.\n"
                + "ERC-6492 third-party end-to-end tests are pending.\n"
                + "```text\nno public client kit inside a code fence\n```\n",
                encoding="utf-8",
            )
            self.assertEqual(gate.check_repo(root), [])

    def test_sdk_readme_resolves_package_relative_code_paths(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _write_clean_fixture(root)
            sdk = root / "sdk"
            (sdk / "src").mkdir(parents=True)
            (sdk / "src/index.ts").touch()
            (sdk / "README.md").write_text("See `src/index.ts` and `src/missing.ts`.\n", encoding="utf-8")
            findings = gate.check_repo(root)
            self.assertEqual([(f.code, f.path) for f in findings], [("BROKEN_CODE_PATH", "sdk/README.md")])
            self.assertIn("src/missing.ts", findings[0].message)

    def test_rejects_stale_erc7579_negation_and_alpha_sdk_version(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _write_clean_fixture(root)
            wp = root / "docs/whitepaper.md"
            wp.write_text(
                wp.read_text(encoding="utf-8") + "\nglaux does not implement EIP-7702 or ERC-7579.\n",
                encoding="utf-8",
            )
            (root / "sdk").mkdir()
            (root / "sdk/package.json").write_text('{"version": "0.1.1"}', encoding="utf-8")
            sdk_doc = root / "docs/sdk.md"
            sdk_doc.write_text("# SDK\n\nVersion `0.1.0-alpha.0`.\n", encoding="utf-8")
            findings = {(f.code, f.path) for f in gate.check_repo(root)}
            self.assertIn(("STALE_CLAIM", "docs/whitepaper.md"), findings)
            self.assertIn(("SDK_VERSION_DRIFT", "docs/sdk.md"), findings)

    def test_live_repository_passes_document_content_checks(self) -> None:
        # Release reference integrity is tested with fixtures and enforced by the docs CLI in CI.
        findings = [f for f in gate.check_repo(REPO_ROOT) if f.code != "CHANGELOG_LINKS"]
        self.assertEqual(findings, [], "\n".join(f.format() for f in findings))



class ReleaseCoherenceTests(unittest.TestCase):
    def setUp(self) -> None:
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        _write_clean_fixture(self.root)

    def write(self, rel: str, content: str) -> None:
        path = self.root / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content, encoding="utf-8")

    def append(self, rel: str, content: str) -> None:
        path = self.root / rel
        self.write(rel, path.read_text(encoding="utf-8") + "\n" + content + "\n")

    def findings(self, code: str) -> list[gate.Finding]:
        return [finding for finding in gate.check_repo(self.root) if finding.code == code]

    def test_exclusion_counts_follow_evidence_for_each_profile(self) -> None:
        def evidence(prague: int, osaka: int) -> None:
            self.write("docs/evidence.md", (
                "# Evidence\n\n## Current CI scope and exclusions\n\n"
                f"The filter excludes {prague} from the main Prague step.\n\n"
                f"Osaka filters 75 more methods (`{osaka}` total).\n"
            ))

        evidence(540, 615)
        self.assertEqual(self.findings("CI_EXCLUSION_DRIFT"), [])

        evidence(542, 617)
        findings = self.findings("CI_EXCLUSION_DRIFT")
        self.assertEqual([finding.path for finding in findings], ["README.md", "README.md"])
        self.assertIn("Prague exclusion count 542", findings[0].message)
        self.assertIn("Osaka exclusion count 617", findings[1].message)

        readme = (self.root / "README.md").read_text(encoding="utf-8")
        self.write(
            "README.md", readme.replace("540 Prague and 615 Osaka", "`542` methods on Prague and `617` on Osaka")
        )
        self.append("README.md", "```text\n540 Prague and 615 Osaka\n```")
        self.assertEqual(self.findings("CI_EXCLUSION_DRIFT"), [])

        self.write("docs/evidence.md", "# Evidence\n\n## Current CI scope and exclusions\n\nCounts pending.\n")
        self.assertEqual([f.path for f in self.findings("CI_EXCLUSION_DRIFT")], ["docs/evidence.md"] * 2)

    def test_sdk_version_tracks_package_with_historical_exceptions(self) -> None:
        package = "sdk/package.json"
        current = "3.2.1"
        self.write(package, json.dumps({"version": current}))
        self.write(
            "docs/sdk.md",
            "# SDK\n\n"
            "`@glaux-eth/sdk` shipped in `v0.4.0`.\n\n"
            "`@glaux-eth/sdk` was introduced in `v0.4.0`.\n\n"
            "Hooks have shipped with `@glaux-eth/sdk` since `0.8.0`.\n\n"
            "Version `2.0.0` adds signing helpers.\n\n"
            "`@glaux-eth/sdk` `2.1.0` shipped with additional planners.\n\n"
            "EntryPoint version `0.7.0` is separate.\n\n"
            "```text\nSDK version 2.0.0\n```\n",
        )
        self.append("SECURITY.md", "`@glaux-eth/sdk` `2.0.0` remains in the support table.")
        _append_release_notes(self.root / "CHANGELOG.md", "`@glaux-eth/sdk` `2.0.0` is a historical release.\n")
        self.write(
            "docs/milestones.md",
            "# Milestones\n\n## What v0.1.0 adds\n\n`@glaux-eth/sdk` `0.1.0` is included.\n",
        )
        self.append("docs/sdk.md", "The [`@glaux-eth/sdk`](../sdk/package.json)\n(`3.2.1`) is current.")
        self.assertEqual(self.findings("SDK_VERSION_DRIFT"), [])

        self.write(package, json.dumps({"version": "3.2.2-beta.1"}))
        findings = self.findings("SDK_VERSION_DRIFT")
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].path, "docs/sdk.md")
        self.assertIn("3.2.1", findings[0].message)
        self.assertIn("3.2.2-beta.1", findings[0].message)

        self.append("docs/sdk.md", "The SDK version is `3.2.2-beta.1`.")
        self.append("docs/sdk.md", "`@glaux-eth/sdk` `0.9.0` is current (introduced in `v0.4.0`).")
        findings = self.findings("SDK_VERSION_DRIFT")
        self.assertEqual(len(findings), 2)
        self.assertIn("0.9.0", findings[-1].message)

    def test_current_release_wording_and_frozen_lineage(self) -> None:
        variants = (
            "Audit remains open for the `v{version}` release.",
            "The `v{version}` candidate includes this feature.",
            "The pre-canonical v{version} candidate remains available.",
            "Specification (v{version} candidate, frozen v0.6.0 core).",
            "Release `v{version}` includes these contracts.",
            "Release `v{version}`\nincludes these contracts.",
            "Bytecode is byte-identical through `v{version}`.",
        )
        for template in variants:
            for version, should_fail in (("0.1.0", True), ("0.1.1", False)):
                with self.subTest(template=template, version=version):
                    self.write("docs/faq.md", template.format(version=version) + "\n")
                    self.assertEqual(bool(self.findings("STATUS_VERSION_DRIFT")), should_fail)
        self.write(
            "docs/faq.md",
            "The v0.6.0 candidate runtimes are documented as frozen sizes.\n\n"
            "The frozen v0.6.0 core remains byte-identical.\n\n"
            "## What v0.1.0 adds\n\nRelease v0.1.0 includes the prototype.\n\n"
            "### Historical measurements\n\nThe v0.1.0 candidate was tested locally.\n",
        )
        self.assertEqual(self.findings("STATUS_VERSION_DRIFT"), [])
        self.append("docs/faq.md", "## Current release\n\nRelease v0.1.0 includes the prototype.")
        self.assertEqual(len(self.findings("STATUS_VERSION_DRIFT")), 1)

    def test_k2_manifest_enables_stale_k1_scope_check(self) -> None:
        sdk = "docs/sdk.md"
        self.write(sdk, "# SDK\n\nIt targets the frozen `v0.6.0` core and supports the opt-in module suite.\n")
        self.assertEqual(self.findings("STALE_K1_SCOPE"), [])

        self.write("deploy/glaux-k2-testnet-candidate.json", "{}")
        findings = self.findings("STALE_K1_SCOPE")
        self.assertEqual([(finding.path, finding.line) for finding in findings], [(sdk, 3)])

        self.write(
            sdk,
            "# SDK\n\n"
            "The SDK exposes deployment manifests for the live `v0.6.0` (`k1`) core and the local "
            "`v0.15.0` (`k2`) candidate through `TESTNET_CANDIDATE_MANIFESTS`. "
            "It supports the opt-in module suite.\n\n"
            "The `v0.6.0` (`k1`) core is live on four Sepolia testnets.\n",
        )
        self.assertEqual(self.findings("STALE_K1_SCOPE"), [])

    def test_stale_k1_scope_covers_each_guarded_document(self) -> None:
        self.write("deploy/glaux-k2-testnet-candidate.json", "{}")
        cases = (
            ("SECURITY.md",
             "The core contracts, their [`codehash.lock`](codehash.lock) entries and manifest are frozen at `v0.6.0`.",
             "[`codehash.lock`](codehash.lock) records the local `v0.15.0` candidate."),
            ("README.md", "Beyond the frozen `v0.6.0` core, the repository includes opt-in modules.",
             "The repository includes opt-in modules."),
            ("docs/evidence.md", "| **Specified** | Covers the candidate with its frozen `v0.6.0` core. |",
             "| **Specified** | Covers the local `v0.15.0` (`k2`) candidate. |"),
            ("docs/evidence.md",
             "| **Exercised in local test bench** | See the [manifest](../deploy/glaux-k1-testnet-candidate.json). |",
             "| **Exercised in local test bench** | Checks cover `k2`. The "
             "[k1 manifest](../deploy/glaux-k1-testnet-candidate.json) records the live `v0.6.0` deployments. |"),
            ("docs/milestones.md", "[`codehash.lock`](../codehash.lock) pins the frozen core.",
             "[`codehash.lock`](../codehash.lock) pins the local `v0.15.0` (`k2`) core."),
        )
        for rel, stale, valid in cases:
            with self.subTest(stale=stale):
                self.write(rel, f"# Doc\n\n{stale}\n")
                self.assertEqual([(f.path, f.line) for f in self.findings("STALE_K1_SCOPE")], [(rel, 3)])
                self.write(rel, f"# Doc\n\n{valid}\n")
                self.assertEqual(self.findings("STALE_K1_SCOPE"), [])

    def test_k2_deployment_claims_require_recorded_chains(self) -> None:
        manifest = "deploy/glaux-k2-testnet-candidate.json"
        faq = "docs/faq.md"
        stale = (
            "The `v0.15.0` (`k2`) core is live on four Sepolia testnets.",
            "The local `k2` candidate has been deployed to Base Sepolia.",
            "The [k2 core](../deploy/glaux-k2-testnet-candidate.json) went\nlive on Sepolia.",
            "Frozen `v0.15.0` core on four Sepolia testnets.",
            "The live `v0.15.0` contracts use the new guard.",
            "| `v0.15.0` (`k2`) | Deployed on Sepolia |",
        )
        self.write(faq, f"# FAQ\n\n{stale[0]}\n")
        self.assertEqual(self.findings("STALE_K1_SCOPE"), [])
        self.write(manifest, "{}")
        for claim in stale:
            with self.subTest(stale=claim):
                self.write(faq, f"# FAQ\n\n{claim}\n")
                self.assertEqual([(f.path, f.line) for f in self.findings("STALE_K1_SCOPE")], [(faq, 3)])
        valid = (
            "The `v0.6.0` (`k1`) core is live on four Sepolia testnets. The `v0.15.0` (`k2`) candidate is local.",
            "The `v0.6.0` core is live, while `v0.15.0` is a local candidate.",
            "The `k2` candidate is not deployed.",
            "Once the `k2` core is live, clients can switch manifests.",
            "The `k2` candidate is deployed on a local Anvil chain.",
            "On `k2`, forwarding checks deployed bytecode.",
            "The `v0.15.0` core accepts a module that is deployed with the expected code hash.",
            "| Contract | v0.6.0 (k1) live address | v0.15.0 (k2) candidate address |",
            "```text\nThe k2 core is live on Sepolia.\n```",
        )
        for text in valid:
            with self.subTest(valid=text):
                self.write(faq, f"# FAQ\n\n{text}\n")
                self.assertEqual(self.findings("STALE_K1_SCOPE"), [])

        _append_release_notes(self.root / "CHANGELOG.md", stale[0] + "\n")
        self.assertEqual(self.findings("STALE_K1_SCOPE"), [])
        self.add_unreleased(stale[0])
        self.assertEqual([f.path for f in self.findings("STALE_K1_SCOPE")], ["CHANGELOG.md"])
        self.write(manifest, json.dumps({"chains": {"base-sepolia": {}}}))
        self.assertEqual(self.findings("STALE_K1_SCOPE"), [])

    def test_release_counts_from_lock_size_suite_and_catalog(self) -> None:
        self.write("codehash.lock", json.dumps({"contracts": [{"name": "Core"}, {"name": "Extra"}]}))
        size = "\n".join(f'string constant ART{i} = "C{i}.sol:C{i}";' for i in range(7))
        self.write(
            "test/size/GlauxSize.t.sol",
            size + '\nstring constant REUSED = "C0.sol:C0";\n'
            '// "Ignored.sol:Ignored"\n'
            'contract Size { function testSize() public view {}\n'
            '/* function testIgnored() external {} */\n'
            'function testFuzzMore(uint256 x) external {}\n'
            'function testPrivateHelper() private {} }\n',
        )
        self.write(
            "scripts/tools/run_mutation_campaign.py",
            'SOURCE = "src/modules/A.sol"\n'
            'OUTSIDE = Mutant(mutant_id="unregistered", path="src/modules/Unused.sol")\n'
            'CATALOG: tuple = (\n'
            '    Mutant(mutant_id="eip7851-one", path=SOURCE),\n'
            '    Mutant(mutant_id="eip7851-two", path=SOURCE),\n'
            '    Mutant(mutant_id="eip8151-one", path="src/modules/B.sol"),\n'
            '    Mutant(mutant_id="other", path="src/modules/B.sol"),\n'
            ')\n',
        )
        current = (
            "2 locked entries, 2/2 strict Osaka size checks and 4 mutants across 2 module sources.\n"
        )
        self.write("docs/milestones.md", current)
        self.write("CONTRIBUTING.md", "The suite checks 7 contracts across 2 tests, including 1 non-core entry.\n")
        self.write(
            "docs/eip7851-migration.md", "3 targets (2 `eip7851-*` and 1 `eip8151-*`). An older run killed 2/2.\n"
        )
        self.write(
            "docs/evidence.md",
            "## v0.1.0 module and client evidence\n\n"
            "13 locked entries, 14/14 strict Osaka size checks and 15 mutants across 16 module sources.\n",
        )
        self.assertEqual(self.findings("RELEASE_COUNT_DRIFT"), [])

        self.write(
            "docs/milestones.md",
            "9 locked entries, 2/8 strict Osaka size checks and 8 mutants across 3 module sources.\n",
        )
        self.write("CONTRIBUTING.md", "The suite checks 8 contracts across 9 tests, including 2 non-core entries.\n")
        self.write("docs/eip7851-migration.md", "4 targets (1 `eip7851-*` and 2 `eip8151-*`).\n")
        self.assertCountEqual(
            [f.message for f in self.findings("RELEASE_COUNT_DRIFT")],
            [
                "lock entries: found 9, expected 2",
                "size tests: found 8, expected 2",
                "mutation targets: found 8, expected 4",
                "mutation sources: found 3, expected 2",
                "size contracts: found 8, expected 7",
                "size tests: found 9, expected 2",
                "non-core size entries: found 2, expected 1",
                "migration and vouch targets: found 4, expected 3",
                "EIP-7851 targets: found 1, expected 2",
                "EIP-8151 targets: found 2, expected 1",
            ],
        )

    def test_readme_strict_osaka_size_suite_count(self) -> None:
        self.append(
            "docs/spec/spec-part-01.md",
            "- **Normative runtime target for `GlauxAccount`:** at most `23,500 B`.\n"
            "- **Action threshold (`GlauxAccount` and `GlauxCold`):** `24,064 B`.",
        )
        self.write(
            "test/size/GlauxSize.t.sol",
            "contract GlauxSize {\n"
            "uint256 constant ACCOUNT_RUNTIME_BUDGET = 23_500;\n"
            "uint256 constant ACCOUNT_RUNTIME_ACTION_THRESHOLD = 24_064;\n"
            + "\n".join(f"function testSize{i}() public {{}}" for i in range(43)) + "\n}",
        )
        claim = "The strict Osaka size suite runs `43` checks (`GlauxSize`)."
        self.append("README.md", claim)
        self.assertEqual(gate.main(["--root", str(self.root)]), 0)

        readme = (self.root / "README.md").read_text(encoding="utf-8")
        self.write("README.md", readme.replace(claim, claim.replace("`43`", "`42`")))
        with redirect_stderr(io.StringIO()) as stderr:
            self.assertEqual(gate.main(["--root", str(self.root)]), 1)
        self.assertIn("size tests: found 42, expected 43", stderr.getvalue())

    def test_stale_claims_require_the_correct_scope(self) -> None:
        variants = (
            ("docs/sdk.md", "The planner never schedules\na migration.",
             "The planner schedules a migration when given signed calldata."),
            ("docs/overview.md", "The oracle supplies a finalized L1 root. Wait for destination L2 block finality.",
             "A finalized L1 root alone is insufficient without destination L2 block finality."),
            ("docs/glossary.md", "Use a finalized L1\nstate root to import the checkpoint.",
             "Wait for destination L2 finality before relying on the import even with a finalized L1 state root."),
            ("docs/overview.md", "The `ERC-1271` vouch module authenticates the signature.",
             "The ecRecover vouch module returns `0xffffffff` from `isValidSignature`."),
            ("docs/client-guidance.md", "Refuse any code starting with\n`0xef0100`. Also check `0xef01`.",
             "Refuse both `0xef0100` and `0xef0101` using the\n`0xef01` prefix check."),
            ("docs/primitives.md", "Reject the EIP-7702 prefix `0xef0100` only.",
             "Reject `0xef01` (which includes `0xef0100`) and EOF magic `0xef00`."),
        )
        for rel, stale, valid in variants:
            with self.subTest(stale=stale):
                self.write(rel, f"## Example\n\n{stale}\n")
                self.assertEqual([(f.path, f.line) for f in self.findings("STALE_CLAIM")], [(rel, 3)])
                self.write(rel, valid + "\n")
                self.assertEqual(self.findings("STALE_CLAIM"), [])
        self.write("docs/sdk.md", "The core rejects forwarding to `0xef0100`.\n")
        self.assertEqual(self.findings("STALE_CLAIM"), [])

    def test_stale_sentence_claims_cover_inflections_and_pqspend_scope(self) -> None:
        variants = (
            ("docs/sdk.md", "The planner never schedules\nmigrations.", "The planner schedules migrations."),
            ("docs/l1-l2-keystore-proofs.md", "Mirrors consume finalized L1\nstate roots.",
             "Mirrors consume finalized L1 state roots after destination L2 finality."),
            ("docs/glossary.md", "The module serves `ERC-1271` vouches.", "The module serves ecRecover vouches."),
            ("docs/post-quantum.md", "Built-in `pqSpend` is always available as a fallback.",
             "Built-in `pqSpend` is available as a fallback while `UPGRADED` is clear."),
            ("docs/concepts.md", "- **Built-in post-quantum spend.** Always available as a fallback.",
             "- **Built-in post-quantum spend.** Available as a fallback on the base core."),
            ("docs/primitives.md", "On an upgraded copy the built-in\nPQ spend remains available.",
             "While `UPGRADED` is clear the built-in PQ spend remains available."),
            ("docs/client-guidance.md", "Without a module, fall back to the built-in `glaux.pqSpend`.",
             "Without a module, fall back to the built-in `glaux.pqSpend` on the base copy."),
            ("docs/faq.md", "The available path is the built-in two-signature SLH-DSA spend.",
             "On the base core the available path is the built-in two-signature SLH-DSA spend."),
        )
        for rel, stale, valid in variants:
            with self.subTest(stale=stale):
                self.write(rel, f"## Example\n\n{stale}\n")
                self.assertEqual([(f.path, f.line) for f in self.findings("STALE_CLAIM")], [(rel, 3)])
                self.write(rel, valid + "\n")
                self.assertEqual(self.findings("STALE_CLAIM"), [])
        # Architecture and unavailability wording are not availability claims. Release notes stay historical.
        self.write("docs/whitepaper.md", (
            "It executes the built-in post-quantum spend directly so that the emergency fallback avoids a hop.\n\n"
            "On an upgraded copy the built-in PQ spend is unavailable.\n"
        ))
        _append_release_notes(self.root / "CHANGELOG.md", "Built-in `pqSpend` is always available.\n")
        self.assertEqual(self.findings("STALE_CLAIM"), [])

    def test_vendor_inventory_and_nested_test_readmes_are_checked(self) -> None:
        for rel in ("lib/VENDORED.md", "test/folder/deeper/README.md"):
            with self.subTest(rel=rel):
                self.write(rel, "[Valid guide](" + ("../" if rel.startswith("lib/") else "../../../") + "README.md)\n")
                self.assertEqual(gate.check_repo(self.root), [])
                self.write(rel, "[Missing fixture](missing.md)\n")
                self.assertEqual([(f.code, f.path) for f in gate.check_repo(self.root)], [("BROKEN_LINK", rel)])
                self.write(rel, "Test inventory.\n")

    def test_app_guides_and_app_code_paths_are_checked(self) -> None:
        guide = "apps/demo/README.md"
        self.write("apps/demo/lib/main.js", "")
        self.write(guide, "# Demo\n\nSee `apps/demo/lib/main.js` and the [project](../../README.md).\n")
        self.assertEqual(gate.check_repo(self.root), [])
        self.write(guide, "# Demo\n\nSee `apps/demo/lib/gone.js` and the [notes](gone.md).\n")
        self.append("docs/faq.md", "Open `apps/demo/lib/gone.js`.")
        self.assertCountEqual(
            [(f.code, f.path) for f in gate.check_repo(self.root)],
            [("BROKEN_CODE_PATH", guide), ("BROKEN_LINK", guide), ("BROKEN_CODE_PATH", "docs/faq.md")],
        )

    def test_solidity_spec_refs_check_comments_and_ignore_strings(self) -> None:
        self.write(
            "docs/spec/README.md",
            "## Section index\n\n- [`§1.2` Requirements](spec-part-01.md#12-requirements)\n",
        )
        sol = "src/upgrades/Replacement.sol"
        self.write(sol, (
            "/// @notice see §1.2\n"
            'string constant EXAMPLE = "https://example.test/§553 and /* §123 */";\n'
            "/* An ordinary comment can also refer to §1.2. */\n"
        ))
        self.assertEqual(self.findings("UNKNOWN_SPEC_REF"), [])

        self.append(sol, "/*\n * Unindexed subsection §1.20.\n */\nuint256 x; // §553")
        findings = self.findings("UNKNOWN_SPEC_REF")
        self.assertEqual([(f.path, f.line) for f in findings], [(sol, 6), (sol, 8)])
        self.assertIn("§1.20", findings[0].message)
        self.assertIn("§553", findings[1].message)

    def add_unreleased(self, notes: str) -> None:
        changelog = (self.root / "CHANGELOG.md").read_text(encoding="utf-8")
        self.write("CHANGELOG.md", changelog.replace("## [0.1.1]", f"## [Unreleased]\n\n{notes}\n\n## [0.1.1]", 1))

    def test_sdk_npm_publication_cannot_return_to_pending(self) -> None:
        self.write("sdk/package.json", json.dumps({"version": "0.12.0"}))
        stale = (
            "`@glaux-eth/sdk` ships in `sdk/`; npm publication and a full end-user wallet remain open.",
            "The npm publication of `@glaux-eth/sdk` `0.12.0` is still pending.",
            "Publication of `0.12.0` to npm remains\nopen.",
            "npm publication and `latest` promotion remain open.",
            "[SDK npm publication (#5)](https://example.com/5) remains a publication-stage item.",
            "Device tests and the pending SDK npm publication block the release.",
            "| SDK npm publication | Open |",
            "- SDK npm publication: pending",
            "`@glaux-eth/sdk` `0.12.0` is unpublished.",
            "`@glaux-eth/sdk` has not yet been published.",
            "Version `0.12.0` is not published on npm.",
            "No public client SDK is published on npm yet.",
            "Published `@glaux-eth/sdk` `0.12.0` on the npm `alpha` channel. Promotion of the npm `latest` dist-tag "
            "(currently `0.1.0-alpha.0`) remains open.",
            "Promoting `latest` from `0.1.0-alpha.0` to `0.12.0` remains open.",
            "Publication of `0.12.0` to the npm `latest` tag remains open.",
            "npm publication is complete, while `latest` promotion remains open.",
            "| [#5](https://example.com/5) SDK npm publication | Published on `alpha`. `latest` promotion is open. |",
            "`@glaux-eth/sdk` `0.12.0` is on the `alpha` channel; `latest` still points to `0.1.0-alpha.0`.",
            "`latest` promotion: pending",
            "Version `0.12.0` is not published on npm, while `0.13.0` is under development.",
        )
        for claim in stale:
            with self.subTest(stale=claim):
                self.write("docs/milestones.md", f"# Milestones\n\n{claim}\n")
                self.assertEqual(
                    [(f.path, f.line) for f in self.findings("SDK_NPM_STATUS")], [("docs/milestones.md", 3)]
                )
        valid = (
            "`@glaux-eth/sdk` `0.12.0` was promoted to `latest` on 2026-12-22.",
            "The npm `latest` and `alpha` tags point to `0.12.0`.",
            "Publication of `@glaux-eth/sdk` `0.13.0` to npm remains open.",
            "`latest` promotion of `0.13.0` remains open.",
            "Version `0.12.0` is published on npm, while npm publication of `0.13.0` remains open.",
            "Promotion of the latest candidate to canonical status remains pending.",
            "The SDK cannot rebuild authorizations that were never published.",
            "Canonical salts remain unpublished.",
            "```text\nSDK npm publication remains open.\n```",
        )
        for text in valid:
            with self.subTest(valid=text):
                self.write("docs/milestones.md", f"# Milestones\n\n{text}\n")
                self.assertEqual(self.findings("SDK_NPM_STATUS"), [])

    def test_sdk_npm_guard_scope_covers_unreleased_notes_only(self) -> None:
        claim = "SDK npm publication remains open."
        _append_release_notes(self.root / "CHANGELOG.md", claim + "\n")
        self.write("sdk/package.json", json.dumps({"version": "0.12.0"}))
        self.assertEqual(self.findings("SDK_NPM_STATUS"), [])
        self.add_unreleased(claim)
        self.assertEqual([f.path for f in self.findings("SDK_NPM_STATUS")], ["CHANGELOG.md"])
        # Before the published version, or without a package, the claim can be accurate.
        self.write("sdk/package.json", json.dumps({"version": "0.11.0"}))
        self.assertEqual(self.findings("SDK_NPM_STATUS"), [])
        (self.root / "sdk/package.json").unlink()
        self.assertEqual(gate.check_repo(self.root), [])

    def test_planned_creation_excludes_optimism_mainnet(self) -> None:
        stale = (
            "Account creation is planned on Ethereum, Base, Optimism, and Arbitrum.",
            "Account creation is planned on **Ethereum, Base,\nOP Mainnet, and Arbitrum**; the final set can change.",
            "Creation is planned for Ethereum, Base, Arbitrum, and OP Mainnet.",
            "Account creation is planned on Ethereum, Base, OP, and Arbitrum.",
        )
        for claim in stale:
            with self.subTest(stale=claim):
                self.write("docs/multichain.md", f"# Networks\n\n{claim}\n")
                self.assertEqual(
                    [(f.path, f.line) for f in self.findings("PLANNED_NETWORK_DRIFT")], [("docs/multichain.md", 3)]
                )
        valid = (
            "Account creation is planned on **Ethereum, Base, and Arbitrum**; Optimism has historical measurements.",
            "Creation is planned for Ethereum, Base, and Arbitrum, while Optimism appears only in benchmarks.",
            "Account creation is planned on Ethereum Sepolia, Base Sepolia, Arbitrum Sepolia, and OP Sepolia.",
            "The core is live on Ethereum, Base, Arbitrum and OP Sepolia.",
            "Historical measurements recorded the P-256 precompile on Ethereum, Base, Optimism and Arbitrum.",
        )
        for text in valid:
            with self.subTest(valid=text):
                self.write("docs/multichain.md", f"# Networks\n\n{text}\n")
                self.assertEqual(self.findings("PLANNED_NETWORK_DRIFT"), [])
        _append_release_notes(self.root / "CHANGELOG.md", stale[0] + "\n")
        self.assertEqual(self.findings("PLANNED_NETWORK_DRIFT"), [])

    def test_lock_totals_follow_the_live_lock_in_every_document(self) -> None:
        self.write("codehash.lock", json.dumps({"contracts": [{"name": f"C{i}"} for i in range(42)]}))
        stale = (
            "[`codehash.lock`](../codehash.lock) pins 41 entries.",
            "The core is frozen at `v0.6.0` and [`codehash.lock`](../codehash.lock) pins 41 entries.",
            "| Frozen core | `codehash.lock` pins 41 entries (41 at `v0.11.0`), all `canonical: false`. |",
            "| Prague and Osaka bytecode | Creation and runtime bytecode matched for all 41 entries. |",
            "| Bytecode (`v0.11.0` snapshot; current `codehash.lock` has 41 entries) | 41/41 |",
            "Prague and Osaka bytecode matched for 41/41 lock entries.",
            "The verifier is one of the 41 noncanonical `codehash.lock` entries.",
        )
        for claim in stale:
            with self.subTest(stale=claim):
                self.write("docs/assurance-status.md", f"# Assurance\n\n{claim}\n")
                self.assertEqual(
                    [(f.path, f.line, f.message) for f in self.findings("RELEASE_COUNT_DRIFT")],
                    [("docs/assurance-status.md", 3, "lock entries: found 41, expected 42")],
                )
        valid = (
            "`codehash.lock` pins 42 entries (41 at `v0.11.0`, plus one aggregator), all `canonical: false`.",
            "| Prague and Osaka bytecode | Creation and runtime bytecode matched for all 41 entries at `v0.11.0`. |",
            "| Bytecode (`v0.11.0` snapshot; current `codehash.lock` has 42 entries) | 41/41 |",
            "CI checks all 42 entries in `codehash.lock`. The recorded `v0.11.0` evidence covers 41 entries.",
            "At `v0.11.0`, `codehash.lock` pinned 41 entries.",
            "The size suite covers 25 non-core `codehash.lock` entries.",
            "The ring holds 16 entries per row.",
            "## v0.1.0 module and client evidence\n\n41/41 entries match on Prague and Osaka.",
        )
        for text in valid:
            with self.subTest(valid=text):
                self.write("docs/assurance-status.md", f"# Assurance\n\n{text}\n")
                self.assertEqual(self.findings("RELEASE_COUNT_DRIFT"), [])

        _append_release_notes(self.root / "CHANGELOG.md", "The release has 41 locked entries.\n")
        self.assertEqual(self.findings("RELEASE_COUNT_DRIFT"), [])
        self.add_unreleased("The new contract brings `codehash.lock` to 41 entries.")
        self.assertEqual([f.path for f in self.findings("RELEASE_COUNT_DRIFT")], ["CHANGELOG.md"])
        (self.root / "codehash.lock").unlink()
        self.assertEqual(self.findings("RELEASE_COUNT_DRIFT"), [])

    def test_mutation_total_reads_all_catalogs_and_rejects_retired_count(self) -> None:
        script = "scripts/tools/run_mutation_campaign.py"
        catalogs = (
            'raise SystemExit("the gate must not run this script")\n'
            'CATALOG: tuple = (\n    Mutant(mutant_id="a", path="src/modules/A.sol"),\n'
            '    Mutant(mutant_id="b", path="src/modules/A.sol"),\n)\n'
            'CORE_CATALOG: tuple = (Mutant(mutant_id="c", path="src/Core.sol"),)\n'
            'UPGRADE_CATALOG = [Mutant(mutant_id="d", path="src/upgrades/U.sol")]\n'
        )
        self.write(script, catalogs + "ALL_MUTANTS = (*CATALOG, *CORE_CATALOG, *UPGRADE_CATALOG)\n")
        stale = (
            ("The mutation catalog lists 119 targets.", 119),
            ("The catalog now has 119 targeted mutants.", 119),
            ("Local runs killed 119/119 mutants.", 119),
            ("The [mutation catalog](../README.md) grew from 1 module mutant to 3 targets.", 3),
        )
        for claim, cited in stale:
            with self.subTest(stale=claim):
                self.write("docs/faq.md", f"# FAQ\n\n{claim}\n")
                self.assertEqual(
                    [(f.path, f.line, f.message) for f in self.findings("RELEASE_COUNT_DRIFT")],
                    [("docs/faq.md", 3, f"mutation catalog: found {cited}, expected 4")],
                )
        for text in (
            "The mutation catalog lists 4 targets, including 2 mutants across 1 module sources.",
            "The mutation catalog grew from 1 module mutants to 4 targets (2 module, 1 core and 1 upgrade).",
            "The suite has 119 unit tests.",
            "## v0.1.0 module and client evidence\n\nThe mutation catalog lists 119 targets.",
        ):
            with self.subTest(valid=text):
                self.write("docs/faq.md", f"# FAQ\n\n{text}\n")
                self.assertEqual(self.findings("RELEASE_COUNT_DRIFT"), [])

        self.write("docs/faq.md", "# FAQ\n\nThe mutation catalog lists 4 targets.\n")
        self.write(script, catalogs + "ALL_MUTANTS = CATALOG + CORE_CATALOG\n")
        self.assertEqual(
            [f.message for f in self.findings("RELEASE_COUNT_DRIFT")], ["mutation catalog: found 4, expected 3"]
        )
        self.write(script, catalogs + "ALL_MUTANTS = load_mutants()\n")
        self.assertEqual([f.path for f in self.findings("RELEASE_COUNT_DRIFT")], [script])
        (self.root / script).unlink()
        self.assertEqual(self.findings("RELEASE_COUNT_DRIFT"), [])

    def test_spec_abi_ordinal_follows_the_public_function_list(self) -> None:
        claim = "The birth self-call uses `SEL_INIT`, adding no {} ABI\nfunction.\n"
        part_3 = "docs/spec/spec-part-03.md"
        self.write(part_3, "# Part 03\n\n" + claim.format("thirteenth"))
        self.assertEqual(self.findings("SPEC_ABI_COUNT"), [])
        self.write("docs/spec/spec-part-02.md", "# Part 02\n\n- **Public ABI functions (12):** `state()`.\n")
        self.assertEqual(self.findings("SPEC_ABI_COUNT"), [])
        self.write("docs/spec/spec-part-02.md", "# Part 02\n\n- **Public ABI functions (13):** `state()`.\n")
        self.assertEqual([(f.path, f.line) for f in self.findings("SPEC_ABI_COUNT")], [(part_3, 3)])
        self.write(part_3, "# Part 03\n\n" + claim.format("fourteenth"))
        self.assertEqual(self.findings("SPEC_ABI_COUNT"), [])

    def assert_stale_claim(self, rel: str, stale: str, valid: str) -> None:
        self.write(rel, f"## Example\n\n{stale}\n")
        self.assertEqual([(f.path, f.line) for f in self.findings("STALE_CLAIM")], [(rel, 3)])
        self.write(rel, f"## Example\n\n{valid}\n")
        self.assertEqual(self.findings("STALE_CLAIM"), [])

    def test_discovery_prose_requires_upgraded_clear(self) -> None:
        valid = "The state word has `ANCHORED` set and both `MODE_PQ` and `UPGRADED` clear."
        for stale in (
            "The state word has `ANCHORED` set and `MODE_PQ` clear.",
            "Verify clone code, `ANCHORED` with clear `MODE_PQ`, and seats.",
            "Accept an emitter if `ANCHORED` is set,\n`MODE_PQ` is clear, and the seat matches.",
            "Authenticate code, `ANCHORED`, clear `MODE_PQ`, and calldata.",
            "Require `MODE_PQ` clear and `ANCHORED` set.",
            "Require `ANCHORED` set and `MODE_PQ` clear even when `UPGRADED` is set.",
        ):
            with self.subTest(stale=stale):
                self.assert_stale_claim("docs/faq.md", stale, valid)
        self.write("docs/faq.md", "# FAQ\n\nWith `ANCHORED` set and `MODE_PQ` clear in the base core, check `c`.\n")
        self.assertEqual(self.findings("STALE_CLAIM"), [])
        self.write("docs/faq.md", "# FAQ\n\nRequire `MODE_PQ` clear and `ANCHORED` set, with `UPGRADED` not set.\n")
        self.assertEqual(self.findings("STALE_CLAIM"), [])
        # The SDK documents are exempt until their own update lands.
        for rel in ("docs/sdk.md", "sdk/README.md"):
            self.write(rel, "# SDK\n\nThe state word has `ANCHORED` set and `MODE_PQ` clear.\n")
        self.assertEqual(self.findings("STALE_CLAIM"), [])

    def test_key_based_discovery_excludes_migrated_and_upgraded_copies(self) -> None:
        self.assert_stale_claim(
            "README.md",
            "Retain the locator (key-based discovery excludes migrated copies).",
            "Retain the locator (key-based discovery excludes migrated and upgraded copies).",
        )
        self.assert_stale_claim(
            "docs/client-guidance.md",
            "Every native `n = 0` account and every migrated copy needs known-address reconstruction.",
            "Every native `n = 0` account and every migrated or upgraded copy needs known-address reconstruction.",
        )

    def test_client_discovery_prose_checks_both_flags(self) -> None:
        valid = "Key-based discovery excludes copies with `MODE_PQ` or `UPGRADED` set."
        for stale in (
            "Both SDK and Python discovery scans exclude copies in `MODE_PQ`.",
            "Retain the address because both discovery scans exclude `MODE_PQ` copies.",
            "**Chain discovery** finds an unknown address; it works only for hybrid copies with `MODE_PQ` clear.",
            "Key-based discovery excludes copies with `UPGRADED` set.",
            "Discovery clients apply [§7.9](spec/spec-part-03.md#79-recovery), including `MODE_PQ` clear and history.",
        ):
            with self.subTest(stale=stale):
                self.assert_stale_claim("docs/client-guidance.md", stale, valid)
        self.write(
            "docs/client-guidance.md",
            "Key-based discovery works only for hybrid copies with both\n`MODE_PQ` and `UPGRADED` clear.\n"
            "A module can still be active while `MODE_PQ` is clear.\n",
        )
        self.assertEqual(self.findings("STALE_CLAIM"), [])

    def test_upgraded_log_reconciliation_is_for_known_addresses(self) -> None:
        self.assert_stale_claim(
            "docs/spec/spec-part-03.md",
            "For a replacement core (`UPGRADED` set), discovery rejection relies on\n"
            "[§7.9](#79-recovery) step 3 reconciling logs from the `Upgraded` event onward.",
            "[§7.9](#79-recovery) step 2 rejects candidates with `UPGRADED` set. "
            "For known-address reconstruction, apply the checks of [§7.9](#79-recovery) step 3\n"
            "and reconcile logs from the `Upgraded` event onward.",
        )

    def test_current_module_prefix_is_two_bytes(self) -> None:
        self.assert_stale_claim(
            "docs/comparison.md",
            "[Status](../README.md#status). `v0.15.0` rejects `0xef0100` module targets.",
            "[Status](../README.md#status). `v0.6.0` rejects `0xef0100` module targets.",
        )
        self.assert_stale_claim(
            "docs/primitives.md",
            "The first three code bytes are not the designator prefix `0xef0100`.",
            "The code does not start with the delegation prefix `0xef01`.",
        )
        self.assert_stale_claim(
            "docs/overview.md",
            "The core rejects module targets whose code begins with `0xef0100`.",
            "The core rejects module targets whose code begins with `0xef01`.",
        )

    def test_safari_reports_are_counted_against_matrix_rows(self) -> None:
        valid = "Two of eight hardware qualification matrix rows (both Safari passkey rows) are verified."
        for stale in (
            "Two of eight Safari passkey rows are verified.",
            "2/8 Safari passkey rows are verified.",
            "The matrix lists eight Safari passkey rows.",
        ):
            with self.subTest(stale=stale):
                self.assert_stale_claim("docs/milestones.md", stale, valid)

    def test_software_verifier_deployment_is_not_optional(self) -> None:
        for rel, claim, offset in (
            ("docs/licences.md", "| `p256-verifier` | Tests and {status} |", 0),
            ("lib/VENDORED.md", "| `lib/p256-verifier` | Tests and {status} as `P256SoftVerifier` |", 0),
            (
                "lib/VENDORED.md",
                "- The software verifier is compiled\n  for tests and {status} as `P256SoftVerifier`.",
                1,
            ),
        ):
            with self.subTest(path=rel, claim=claim):
                self.write(rel, "# Licences\n\n" + claim.format(status="optional deployment"))
                self.assertEqual(
                    [(f.path, f.line) for f in self.findings("FACTUAL_REGRESSION")], [(rel, 3 + offset)],
                )
                self.write(rel, "# Licences\n\n" + claim.format(status="required core deployment"))
                self.assertEqual(self.findings("FACTUAL_REGRESSION"), [])
        self.write("lib/VENDORED.md", "# Vendored\n\n| Add-on | Tests and optional deployment |\n")
        self.assertEqual(self.findings("FACTUAL_REGRESSION"), [])

    def test_frozen_core_component_claims_require_historical_scope(self) -> None:
        for rel, stale, valid in (
            (
                "CONTRIBUTING.md",
                "Covers 6 frozen\ncore components.",
                "Covers 6 core contracts (the local v0.15.0 k2 candidate).",
            ),
            (
                "docs/multichain.md",
                "The six frozen core components are immutable.",
                "The six immutable core contracts are network independent.",
            ),
        ):
            with self.subTest(path=rel):
                self.write(rel, f"# Core\n\n{stale}\n")
                self.assertEqual([(f.path, f.line) for f in self.findings("STALE_K1_SCOPE")], [(rel, 3)])
                self.write(rel, f"# Core\n\n{valid}\n")
                self.assertEqual(self.findings("STALE_K1_SCOPE"), [])
                self.write(rel, "# Core\n\nThe six frozen core components of v0.6.0 are live on testnets.\n")
                self.assertEqual(self.findings("STALE_K1_SCOPE"), [])

    def test_older_changelog_sections_do_not_describe_the_checkout(self) -> None:
        clean = (self.root / "CHANGELOG.md").read_text(encoding="utf-8")
        older_footer = "[0.1.0]: https://example.com/glaux/releases/tag/v0.1.0\n"
        for claim in ("The SDK is prepared in this\ncheckout.", "This checkout embeds the pins."):
            with self.subTest(claim=claim):
                body, footer = clean.split("[Unreleased]:", 1)
                older = f"## [0.1.0] - 2026-12-01\n\n{claim}\n\n"
                self.write("CHANGELOG.md", body + older + "[Unreleased]:" + footer + older_footer)
                self.assertEqual([f.path for f in self.findings("STALE_CLAIM")], ["CHANGELOG.md"])
        self.write("CHANGELOG.md", clean)
        _append_release_notes(self.root / "CHANGELOG.md", "The SDK is prepared in this checkout.\n")
        self.assertEqual(self.findings("STALE_CLAIM"), [])

    def test_size_budget_follows_the_specification_thresholds(self) -> None:
        rel = "test/size/GlauxSize.t.sol"
        spec = "docs/spec/spec-part-01.md"
        target = "- **Normative runtime target for `GlauxAccount`:** at most `23,500 B`."
        threshold = "- **Action threshold (`GlauxAccount` and `GlauxCold`):** `24,064 B`."
        self.append(spec, f"{target}\n{threshold}")
        source = (
            "uint256 internal constant ACCOUNT_RUNTIME_BUDGET = 23_500;\n"
            "uint256 internal constant ACCOUNT_RUNTIME_ACTION_THRESHOLD = 24_064;\n"
        )
        for old, new, name in (
            ("23_500", "22_528", "ACCOUNT_RUNTIME_BUDGET"),
            ("24_064", "24_576", "ACCOUNT_RUNTIME_ACTION_THRESHOLD"),
            (
                "uint256 internal constant ACCOUNT_RUNTIME_BUDGET",
                "// constant ACCOUNT_RUNTIME_BUDGET",
                "ACCOUNT_RUNTIME_BUDGET",
            ),
            (
                "uint256 internal constant ACCOUNT_RUNTIME_BUDGET = 23_500;",
                'string x = "constant ACCOUNT_RUNTIME_BUDGET = 23_500;";',
                "ACCOUNT_RUNTIME_BUDGET",
            ),
        ):
            with self.subTest(new=new):
                self.write(rel, source.replace(old, new))
                findings = self.findings("SIZE_BUDGET_DRIFT")
                self.assertEqual([f.path for f in findings], [rel])
                self.assertIn(name, findings[0].message)
        self.write(rel, source)
        self.assertEqual(self.findings("SIZE_BUDGET_DRIFT"), [])
        self.write(spec, f"{target}\n")
        self.assertEqual([f.path for f in self.findings("SIZE_BUDGET_DRIFT")], [spec])

    def test_adr_event_layout_count_follows_the_core_events(self) -> None:
        rel = "docs/adr-pre-canonical-v1.md"
        events = " ".join(f"event E{i}(uint8 n);" for i in range(8))
        self.write("src/lib/GlauxConstants.sol", events + '\n// event Retired(uint8 n);\nstring x = "event Fake(";\n')
        self.write(rel, "# ADR\n\nThe five event layouts are retained.\n")
        self.assertEqual(
            [(f.path, f.line, f.message) for f in self.findings("EVENT_COUNT_DRIFT")],
            [(rel, 3, "core event layouts: found 5, expected 8")],
        )
        for valid in ("All eight core event layouts are retained.", "All 8 core event layouts are retained."):
            self.write(rel, f"# ADR\n\n{valid}\n")
            self.assertEqual(self.findings("EVENT_COUNT_DRIFT"), [])


if __name__ == "__main__":
    unittest.main()
