# SPDX-License-Identifier: MIT
"""Tests for the offline bundle of `apps/recovery-web/`."""

from __future__ import annotations

import gzip
import hashlib
import io
import json
import os
import re
import subprocess
import sys
import tarfile
import tempfile
import unittest
from pathlib import Path

from scripts.tools import package_recovery_web as tool

SCRIPT = Path(tool.__file__).resolve()
REPO_ROOT = SCRIPT.parents[2]

FILES = {
    "README.md": "# app\n\nSee <https://docs.example/>.\n",
    "app.mjs": 'import "./lib/hex.js";\n',
    "index.html": '<!doctype html><link rel="stylesheet" href="./styles.css"><a href="https://docs.example/">d</a>\n',
    "lib/hex.js": "globalThis.hex = 1;\n",
    "lib/start.js": "// start\n",
    "styles.css": "body { margin: 0; }\n",
}


def _run(*args: object) -> subprocess.CompletedProcess[str]:
    command = [sys.executable, str(SCRIPT), *map(str, args)]
    return subprocess.run(command, capture_output=True, text=True, check=False)


def _write_tree(root: Path) -> Path:
    app = root / "apps" / "recovery-web"
    for path, text in FILES.items():
        target = app / path
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(text.encode("utf-8"))
    return app


def _member(name: str, data: bytes = b"") -> tuple[tarfile.TarInfo, bytes]:
    info = tarfile.TarInfo(name)
    info.size = len(data)
    return info, data


def _tar(members: list[tuple[tarfile.TarInfo, bytes]]) -> bytes:
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w", format=tarfile.USTAR_FORMAT) as tar:
        for info, data in members:
            tar.addfile(info, io.BytesIO(data))
    return buffer.getvalue()


class _TempCase(unittest.TestCase):
    def setUp(self) -> None:
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.tmp = Path(temporary.name)
        self.root = self.tmp / "src"
        self.app = _write_tree(self.root)

    def build(self, root: Path, out: str) -> tuple[Path, Path]:
        result = _run("build", "--root", root, "--out-dir", self.tmp / out, "--version", "v1.2.3", "--json")
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        return self.tmp / out / tool.ARCHIVE_NAME, self.tmp / out / tool.MANIFEST_NAME


class BuildTest(_TempCase):
    def test_two_builds_are_identical(self) -> None:
        other = self.tmp / "other"
        app = _write_tree(other)
        # Timestamps, permissions and excluded files must not change the output.
        os.utime(app / "index.html", (1_000_000, 1_000_000))
        (app / "app.mjs").chmod(0o755)
        for path in ("test/a.test.mjs", "__pycache__/x.pyc", "lib/.hidden", "lib/hex.js~", "lib/.start.js.swp"):
            (app / path).parent.mkdir(exist_ok=True)
            (app / path).write_bytes(b"\xff\x00")

        first_archive, first_manifest = self.build(self.root, "one")
        second_archive, second_manifest = self.build(other, "two")

        self.assertEqual(first_archive.read_bytes(), second_archive.read_bytes())
        self.assertEqual(first_manifest.read_bytes(), second_manifest.read_bytes())

    def test_archive_and_manifest_format(self) -> None:
        archive, manifest_path = self.build(self.root, "out")
        data = archive.read_bytes()
        text = manifest_path.read_text(encoding="utf-8")
        manifest = json.loads(text)

        self.assertEqual(text, json.dumps(manifest, indent=2, sort_keys=True) + "\n")
        self.assertEqual(manifest["schema"], "glaux.recovery-web-bundle.v1")
        self.assertEqual(manifest["version"], "v1.2.3")
        self.assertEqual(manifest["archive_sha256"], hashlib.sha256(data).hexdigest())
        self.assertEqual(manifest["archive_bytes"], len(data))
        self.assertEqual([entry["path"] for entry in manifest["files"]], sorted(FILES))
        self.assertEqual(data[4:8], b"\0\0\0\0")
        with tarfile.open(archive, mode="r:gz") as tar:
            members = tar.getmembers()
        self.assertEqual([member.name for member in members], [tool.PREFIX + path for path in sorted(FILES)])
        for member in members:
            self.assertEqual((member.mode, member.uid, member.gid, member.mtime), (0o644, 0, 0, 0))
            self.assertEqual((member.uname, member.gname), ("", ""))

    def test_stored_gzip_round_trips_across_block_boundaries(self) -> None:
        for size in (0, 1, 0xFFFF, 0x10000, 200_000):
            data = bytes(index % 251 for index in range(size))
            self.assertEqual(gzip.decompress(tool._gzip_stored(data)), data)

    def assert_refused(self, code: str) -> None:
        result = _run("build", "--root", self.root, "--out-dir", self.tmp / "out", "--json")
        self.assertEqual(result.returncode, 2, result.stdout + result.stderr)
        self.assertTrue(json.loads(result.stdout)["error"].startswith(code), result.stdout)
        self.assertFalse((self.tmp / "out").exists())

    def test_refuses_symlink(self) -> None:
        (self.app / "lib" / "link.js").symlink_to(self.app / "app.mjs")
        self.assert_refused("SYMLINK")

    def test_refuses_unexpected_file(self) -> None:
        (self.app / "logo.png").write_bytes(b"\x89PNG")
        self.assert_refused("UNEXPECTED_FILE")

    def test_refuses_non_utf8_file(self) -> None:
        (self.app / "lib" / "hex.js").write_bytes(b"\xff\xfe")
        self.assert_refused("BINARY")

    def test_refuses_missing_file(self) -> None:
        (self.app / "styles.css").unlink()
        self.assert_refused("MISSING_FILE")

    def test_refuses_external_resources(self) -> None:
        cases = {
            "index.html": (
                '<script src="https://cdn.example/a.js"></script>',
                '<link rel="stylesheet" href="http://cdn.example/a.css">',
                '<script src="//cdn.example/a.js"></script>',
                '<style>@import "https://cdn.example/a.css";</style>',
            ),
            "styles.css": (
                '@import "https://cdn.example/a.css";',
                "@import url(//cdn.example/a.css);",
                "body { background: url('HTTPS://cdn.example/a.png'); }",
            ),
        }
        for path, texts in cases.items():
            for text in texts:
                with self.subTest(text=text):
                    (self.app / path).write_text(text, encoding="utf-8")
                    self.assert_refused("EXTERNAL_URL")
                    (self.app / path).write_text(FILES[path], encoding="utf-8")


class VerifyTest(_TempCase):
    def setUp(self) -> None:
        super().setUp()
        self.archive, self.manifest = self.build(self.root, "out")

    def verify(self) -> tuple[int, dict]:
        result = _run("verify", "--archive", self.archive, "--manifest", self.manifest, "--json")
        return result.returncode, json.loads(result.stdout)

    def members(self) -> list[tuple[tarfile.TarInfo, bytes]]:
        with tarfile.open(self.archive, mode="r:gz") as tar:
            return [(member, tar.extractfile(member).read()) for member in tar.getmembers()]

    def edit_manifest(self, **changes: object) -> None:
        manifest = json.loads(self.manifest.read_text(encoding="utf-8"))
        manifest.update(changes)
        self.manifest.write_text(json.dumps(manifest), encoding="utf-8")

    def replace_tar(self, raw: bytes) -> None:
        """Replace the archive and pin its new hash, so that the member checks are reached."""
        data = gzip.compress(raw, mtime=0)
        self.archive.write_bytes(data)
        self.edit_manifest(archive_sha256=hashlib.sha256(data).hexdigest(), archive_bytes=len(data))

    def assert_findings(self, *codes: str) -> None:
        returncode, report = self.verify()
        self.assertEqual(returncode, 1, report)
        self.assertEqual(report["status"], "FAILED")
        self.assertEqual([finding.split(":")[0] for finding in report["findings"]], list(codes), report)

    def test_fresh_bundle_verifies(self) -> None:
        returncode, report = self.verify()
        self.assertEqual(returncode, 0, report)
        self.assertEqual(report["status"], "VERIFIED")
        self.assertEqual(report["files"], len(FILES))

    def test_modified_archive_byte(self) -> None:
        data = bytearray(self.archive.read_bytes())
        data[len(data) // 2] ^= 1
        self.archive.write_bytes(bytes(data))
        self.assert_findings("ARCHIVE_SHA256")

    def test_mismatched_manifest_hash(self) -> None:
        self.edit_manifest(archive_sha256="0" * 64)
        self.assert_findings("ARCHIVE_SHA256")

    def test_modified_file_in_tar(self) -> None:
        members = self.members()
        info, data = members[0]
        members[0] = (info, data.swapcase())
        self.replace_tar(_tar(members))
        self.assert_findings("MEMBER_SHA256")

    def test_extra_file_in_tar(self) -> None:
        self.replace_tar(_tar([*self.members(), _member(tool.PREFIX + "lib/extra.js", b"x")]))
        self.assert_findings("UNEXPECTED_MEMBER")

    def test_missing_file_in_tar(self) -> None:
        self.replace_tar(_tar(self.members()[1:]))
        self.assert_findings("MISSING_MEMBER")

    def test_symlink_member(self) -> None:
        members = self.members()
        link, _ = _member(members[0][0].name)
        link.type = tarfile.SYMTYPE
        link.linkname = "app.mjs"
        self.replace_tar(_tar([(link, b""), *members[1:]]))
        self.assert_findings("NOT_REGULAR")

    def test_path_traversal_and_absolute_members(self) -> None:
        extra = [_member(tool.PREFIX + "../evil.js", b"x"), _member("/etc/evil.js", b"x")]
        self.replace_tar(_tar([*self.members(), *extra]))
        self.assert_findings("UNSAFE_PATH", "UNSAFE_PATH")

    def test_duplicate_member(self) -> None:
        members = self.members()
        self.replace_tar(_tar([*members, members[0]]))
        self.assert_findings("DUPLICATE_MEMBER")

    def test_changed_permissions(self) -> None:
        members = self.members()
        members[0][0].mode = 0o755
        self.replace_tar(_tar(members))
        self.assert_findings("METADATA")

    def test_member_hidden_after_end_marker(self) -> None:
        self.replace_tar(_tar(self.members()) + _tar([_member(tool.PREFIX + "lib/hidden.js", b"x")]))
        self.assert_findings("TRAILING_DATA")

    def assert_malformed(self, text: str) -> None:
        self.manifest.write_text(text, encoding="utf-8")
        returncode, report = self.verify()
        self.assertEqual(returncode, 2, report)
        self.assertEqual(report["status"], "ERROR")

    def test_duplicate_manifest_key(self) -> None:
        text = self.manifest.read_text(encoding="utf-8")
        self.assert_malformed(text.replace("{", '{\n  "schema": "glaux.recovery-web-bundle.v1",', 1))

    def test_malformed_manifests(self) -> None:
        good = json.loads(self.manifest.read_text(encoding="utf-8"))
        first, rest = good["files"][0], good["files"][1:]
        cases = {
            "extra field": {**good, "extra": 1},
            "missing field": {key: value for key, value in good.items() if key != "version"},
            "short hash": {**good, "archive_sha256": "ab"},
            "float size": {**good, "archive_bytes": float(good["archive_bytes"])},
            "boolean file size": {**good, "files": [{**first, "bytes": True}, *rest]},
            "bad file hash": {**good, "files": [{**first, "sha256": "Z" * 64}, *rest]},
            "traversal path": {**good, "files": [{**first, "path": "../x"}, *rest]},
            "duplicate entry": {**good, "files": [first, *good["files"]]},
        }
        for name, manifest in cases.items():
            with self.subTest(name):
                self.assert_malformed(json.dumps(manifest))
        with self.subTest("not JSON"):
            self.assert_malformed("{")

    def test_usage_error(self) -> None:
        self.assertEqual(_run("verify", "--archive", self.archive).returncode, 2)


class RepositoryTest(unittest.TestCase):
    def test_live_app_builds_and_verifies(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            out = Path(temporary)
            built = _run("build", "--root", REPO_ROOT, "--out-dir", out)
            self.assertEqual(built.returncode, 0, built.stdout + built.stderr)
            manifest = out / tool.MANIFEST_NAME
            verified = _run("verify", "--archive", out / tool.ARCHIVE_NAME, "--manifest", manifest)
            self.assertEqual(verified.returncode, 0, verified.stdout + verified.stderr)
            paths = {entry["path"] for entry in json.loads(manifest.read_text(encoding="utf-8"))["files"]}

        self.assertLessEqual({"index.html", "styles.css", "app.mjs", "README.md", "lib/start.js"}, paths)
        self.assertFalse([path for path in paths if path.startswith("test/")])
        # Every library file that the page loads from disk is in the bundle.
        start = (REPO_ROOT / "apps" / "recovery-web" / "lib" / "start.js").read_text(encoding="utf-8")
        names = re.findall(r'"(\w+)"', re.search(r"const LIBRARY = \[(.*?)\]", start).group(1))
        self.assertTrue(names)
        self.assertLessEqual({f"lib/{name}.js" for name in names}, paths)


if __name__ == "__main__":
    unittest.main()
