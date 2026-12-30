# SPDX-License-Identifier: MIT
"""Tests for the offline bundle of `apps/recovery-web/`."""

from __future__ import annotations

import gzip
import hashlib
import io
import json
import os
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
import unittest
from html import escape
from pathlib import Path

from scripts.tools import package_recovery_web as tool

SCRIPT = Path(tool.__file__).resolve()
REPO_ROOT = SCRIPT.parents[2]

PAGE_CSP = (
    '<meta http-equiv="Content-Security-Policy" content="'
    "default-src 'none'; script-src 'self' file:; style-src 'self' file:; img-src data:; "
    "connect-src https: http://localhost:* http://127.0.0.1:*; base-uri 'none'; form-action 'none'"
    '">'
)

FILES = {
    "LICENSE": "MIT License\n",
    "README.md": "# app\n\nSee <https://docs.example/>.\n",
    "app.mjs": 'import "./lib/hex.js";\n',
    "index.html": (
        f'<!doctype html><html><head><meta charset="utf-8"/>{PAGE_CSP}'
        '<link rel="stylesheet" href="./styles.css"><script src="./lib/start.js"></script>'
        '</head><body><a href="https://docs.example/">d</a></body></html>\n'
    ),
    "lib/hex.js": "globalThis.hex = 1;\n",
    "lib/start.js": 'const LIBRARY = ["hex"];\n',
    "styles.css": "body { margin: 0; }\n",
}


def _run(*args: object) -> subprocess.CompletedProcess[str]:
    command = [sys.executable, str(SCRIPT), *map(str, args)]
    return subprocess.run(command, capture_output=True, text=True, check=False)


def _write_tree(root: Path) -> Path:
    app = root / "apps" / "recovery-web"
    for path, text in FILES.items():
        target = (root if path == "LICENSE" else app) / path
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


def _library_names(case: unittest.TestCase, start: str) -> list[str]:
    """Return the names in the `const LIBRARY = [...]` array of `lib/start.js`."""
    library_match = re.search(r"const LIBRARY = \[(.*?)\]", start, re.DOTALL)
    case.assertIsNotNone(library_match, "lib/start.js has no LIBRARY array")
    return re.findall(r'"([^"]+)"', library_match.group(1))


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
        self.assertEqual(data[9], 255)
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

    def assert_refused(self, code: str, *, out: str = "out") -> None:
        out_dir = self.tmp / out
        result = _run("build", "--root", self.root, "--out-dir", out_dir, "--json")
        self.assertEqual(result.returncode, 2, result.stdout + result.stderr)
        self.assertTrue(json.loads(result.stdout)["error"].startswith(code), result.stdout)
        self.assertFalse(out_dir.exists())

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

    def test_refuses_missing_asset(self) -> None:
        (self.app / "lib" / "hex.js").unlink()
        self.assert_refused("MISSING_ASSET")

    def test_discovers_added_library_modules(self) -> None:
        for name in ("backup", "descriptor"):
            (self.app / "lib" / f"{name}.js").write_text(f"export const {name} = 1;\n", encoding="utf-8")
        (self.app / "app.mjs").write_text('import "./lib/backup.js";\n', encoding="utf-8")
        archive, manifest = self.build(self.root, "out")
        paths = {entry["path"] for entry in json.loads(manifest.read_text(encoding="utf-8"))["files"]}
        self.assertLessEqual({"lib/backup.js", "lib/descriptor.js"}, paths)
        verified = _run("verify", "--archive", archive, "--manifest", manifest)
        self.assertEqual(verified.returncode, 0, verified.stdout + verified.stderr)

    def test_multi_line_library_array_is_parsed_and_bundled(self) -> None:
        start = 'const LIBRARY = [\n  "keccak",\n  "backup",\n  "descriptor",\n];\n'
        (self.app / "lib" / "start.js").write_text(start, encoding="utf-8")
        for name in ("keccak", "backup", "descriptor"):
            (self.app / "lib" / f"{name}.js").write_text("// library\n", encoding="utf-8")

        names = _library_names(self, start)
        _, manifest = self.build(self.root, "out")

        self.assertEqual(names, ["keccak", "backup", "descriptor"])
        paths = {entry["path"] for entry in json.loads(manifest.read_text(encoding="utf-8"))["files"]}
        self.assertLessEqual({f"lib/{name}.js" for name in names}, paths)

        # Every library file is bundled, so only a missing one shows that the array was read to its last line.
        shutil.rmtree(self.tmp / "out")
        (self.app / "lib" / "descriptor.js").unlink()
        self.assert_refused("MISSING_ASSET: 'lib/start.js' loads './lib/descriptor.js'")

    def test_refuses_missing_classic_script(self) -> None:
        for prefix in ("", '/* Former loader:\nconst LIBRARY = ["hex"];\n*/\n'):
            with self.subTest(prefix=prefix):
                start = prefix + 'const LIBRARY = ["hex", "disk-only"];\n'
                (self.app / "lib" / "start.js").write_text(start, encoding="utf-8")
                self.assert_refused("MISSING_ASSET: 'lib/start.js' loads './lib/disk-only.js'")

    def test_refuses_classic_library_it_cannot_read_completely(self) -> None:
        cases = {
            "absent": "load(name);",
            "only in a comment": '// const LIBRARY = ["hex"];',
            "only in a string": """const text = 'const LIBRARY = ["hex"];';""",
            "not an array": 'const LIBRARY = "hex";',
            "empty": "const LIBRARY = [];",
            "unterminated": 'const LIBRARY = ["hex"',
            "missing comma": 'const LIBRARY = ["hex" "hex2"];',
            "computed name": 'const LIBRARY = ["hex", name];',
            "template name": "const LIBRARY = [`hex`];",
            "escaped name": r'const LIBRARY = ["he\x78"];',
            "traversal": 'const LIBRARY = ["../app"];',
            "external": 'const LIBRARY = ["https://cdn.example/a"];',
            "duplicate name": 'const LIBRARY = ["hex", "hex"];',
            "extended array": 'const LIBRARY = ["hex"].concat(["disk-only"]);',
            "second declaration": '{ const LIBRARY = ["hex"]; }\nconst LIBRARY = ["disk-only"];',
        }
        for case, start in cases.items():
            with self.subTest(case=case):
                (self.app / "lib" / "start.js").write_text(start, encoding="utf-8")
                self.assert_refused("CLASSIC_LIBRARY")

    def test_library_array_allows_comments_and_both_quotes(self) -> None:
        start = "const /* a */ LIBRARY = [ // ] \"disk-only\"\n  'hex', /* \"disk-only\", */\n] /* end */;\n"
        (self.app / "lib" / "start.js").write_text(start, encoding="utf-8")
        self.build(self.root, "out")

    def test_requires_offline_csp_before_assets(self) -> None:
        original = FILES["index.html"]
        missing = original.replace(PAGE_CSP, "")
        undeclared = "CSP: index.html must declare the offline policy before loading assets"
        misused = "CSP: index.html must use the offline policy once at the start of its head"
        cases = {
            "missing": (missing, undeclared),
            "commented out": (original.replace(PAGE_CSP, f"<!-- {PAGE_CSP} -->"), undeclared),
            "weak": (original.replace("script-src 'self' file:", "script-src https:"), misused),
            "extra source": (original.replace("img-src data:", "img-src data: https:"), misused),
            "late": (missing.replace("</head>", PAGE_CSP + "</head>"), undeclared),
            "in body": (
                f"<!doctype html><html><head></head><body>{PAGE_CSP}</body></html>",
                "CSP: index.html ended an element before declaring the offline policy",
            ),
            "no head": (f"<!doctype html><html>{PAGE_CSP}</html>", misused),
            "after text": (original.replace(PAGE_CSP, "text" + PAGE_CSP), "CSP: index.html has content before"),
            "no elements": ("<!doctype html>\n", "CSP: index.html is missing the offline policy"),
            "duplicate attribute": (
                original.replace(PAGE_CSP, PAGE_CSP.replace(' content="', ' content="default-src *" content="')),
                misused,
            ),
            "second policy": (original.replace("</head>", PAGE_CSP + "</head>"), misused),
            # Python versions read these two tags differently, but browsers ignore the policy in both.
            "doubled equals sign": (original.replace("http-equiv=", "http-equiv=="), "CSP"),
            "no-break space": (original.replace("<meta http-equiv", "<meta \u00a0http-equiv"), "CSP"),
        }
        for case, (html, error) in cases.items():
            with self.subTest(case=case):
                (self.app / "index.html").write_text(html, encoding="utf-8")
                self.assert_refused(error)

    def test_accepts_equivalent_csp_spellings(self) -> None:
        original = FILES["index.html"]
        cases = {
            "uppercase names": original.replace("<meta http-equiv", "<META HTTP-EQUIV").replace("content=", "CONTENT="),
            "unquoted name": original.replace('"Content-Security-Policy"', "content-security-policy"),
            "earlier comment": original.replace(PAGE_CSP, "<!-- policy -->\n" + PAGE_CSP),
        }
        for case, html in cases.items():
            with self.subTest(case=case):
                self.assertNotEqual(html, original)
                (self.app / "index.html").write_text(html, encoding="utf-8")
                self.build(self.root, "out")

    def test_refuses_comments_that_parsers_end_differently(self) -> None:
        # In the first case a browser still reads the policy as part of the comment.
        comments = ("<!-- -- >", "<!-->", "<!--->", "<!-- --!>", "<![CDATA[>")
        for index, markup in enumerate(comments):
            with self.subTest(markup=markup, document="page"):
                html = FILES["index.html"].replace(PAGE_CSP, f"{markup}{PAGE_CSP}<!-- -->")
                (self.app / "index.html").write_text(html, encoding="utf-8")
                self.assert_refused("AMBIGUOUS_COMMENT")
            with self.subTest(markup=markup, document="srcdoc"):
                srcdoc = escape(f"{markup}<span>Offline</span><!-- -->")
                iframe = f'<iframe srcdoc="{srcdoc}"></iframe>'
                html = FILES["index.html"].replace("</body>", f"{iframe}</body>")
                (self.app / "index.html").write_text(html, encoding="utf-8")
                self.assert_refused("AMBIGUOUS_COMMENT", out=f"srcdoc-{index}")

    def test_refuses_external_resources(self) -> None:
        cases = {
            "index.html": (
                '<script src="https://cdn.example/a.js"></script>',
                '<link rel="stylesheet" href="http://cdn.example/a.css">',
                '<script src="//cdn.example/a.js"></script>',
                '<style>@import "https://cdn.example/a.css";</style>',
                '<script type="module">import "https://cdn.example/a.js";</script>',
                '<link rel="preload" as="image" imagesrcset="data:image/png;base64,abc 1x, //cdn.example/a.png 2x">',
                '<iframe srcdoc="&lt;img src=&quot;https://cdn.example/a.png&quot;&gt;"></iframe>',
            ),
            "styles.css": (
                '@import "https://cdn.example/a.css";',
                "@import url(//cdn.example/a.css);",
                "body { background: url('HTTPS://cdn.example/a.png'); }",
                r"""body { background: u\72l(\68 ttps://cdn.example/a.png); }""",
                r"""@\69mport/**/ 'https://cdn.example/a.css';""",
                'body { background: image-set(url("data:,") 1x, "https://cdn.example/a.png" 2x); }',
                'body { background: url(/*comment*/ "https://cdn.example/a.png"); }',
                "body { background: url(/*comment*/ 'https://cdn.example/a.png'); }",
            ),
            "app.mjs": (
                'import "./lib/hex.js";\nexport { item } from "https://cdn.example/a.js";',
                'import /* asset */ ("//cdn.example/a.js");',
                r'import "\x68ttps://cdn.example/a.js";',
            ),
            "lib/start.js": ('load("https://cdn.example/a.js");', 'script.src = "https://cdn.example/a.js";'),
        }
        for path, texts in cases.items():
            for text in texts:
                with self.subTest(text=text):
                    source = FILES[path].replace("</head>", text + "</head>") if path == "index.html" else text
                    (self.app / path).write_text(source, encoding="utf-8")
                    self.assert_refused("EXTERNAL_URL")
                    (self.app / path).write_text(FILES[path], encoding="utf-8")

    def test_non_loading_text_is_allowed(self) -> None:
        (self.app / "app.mjs").write_text(
            """// import "https://cdn.example/a.js";
const endpoint = "https://rpc.example/";
const example = 'import "https://cdn.example/a.js";';
const quote = /["']/;
import "./lib/hex.js";
""",
            encoding="utf-8",
        )
        (self.app / "styles.css").write_text(
            """/* url(https://cdn.example/a.png) */
body::before { content: 'url(https://cdn.example/a.png)'; }
""",
            encoding="utf-8",
        )
        self.build(self.root, "out")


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
        self.replace_archive(gzip.compress(raw, mtime=0))

    def replace_archive(self, data: bytes) -> None:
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
        for member_type in (tarfile.SYMTYPE, tarfile.LNKTYPE, tarfile.FIFOTYPE, tarfile.CHRTYPE):
            with self.subTest(member_type=member_type):
                entry, _ = _member(members[0][0].name)
                entry.type = member_type
                entry.linkname = "app.mjs"
                self.replace_tar(_tar([(entry, b""), *members[1:]]))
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

    def test_out_of_order_members(self) -> None:
        self.replace_tar(_tar(list(reversed(self.members()))))
        self.assert_findings("MEMBER_ORDER")

    def test_gzip_requires_exactly_one_complete_stream(self) -> None:
        data = self.archive.read_bytes()
        for archive in (data + b"\x00", data + b"extra", data + gzip.compress(b""), data[:-1]):
            with self.subTest(bytes=len(archive)):
                self.replace_archive(archive)
                self.assert_input_error("BAD_ARCHIVE")

    def test_rejects_bad_gzip_trailer_after_archive_sha256_matches(self) -> None:
        original = self.archive.read_bytes()
        for offset in (-8, -4):
            with self.subTest(offset=offset):
                data = bytearray(original)
                data[offset] ^= 1
                self.replace_archive(bytes(data))
                self.assert_input_error("BAD_ARCHIVE")

    def test_tar_requires_two_complete_end_blocks(self) -> None:
        members = self.members()
        raw = _tar(members)
        end = sum(512 + (info.size + 511) // 512 * 512 for info, _ in members)
        for suffix in (0, 512, 1025):
            with self.subTest(suffix=suffix):
                self.replace_tar(raw[: end + suffix])
                self.assert_input_error("BAD_ARCHIVE")

    def test_tar_rejects_extension_records(self) -> None:
        extension, data = _member("extension", b"optional metadata")
        extension.type = tarfile.XGLTYPE
        self.replace_tar(_tar([(extension, data), *self.members()]))
        self.assert_findings("NOT_REGULAR")

    def test_tar_rejects_member_larger_than_the_stream(self) -> None:
        info, _ = self.members()[0]
        info.size = tool.MAX_TAR_BYTES
        self.replace_tar(info.tobuf(format=tarfile.USTAR_FORMAT) + bytes(1024))
        self.assert_input_error("BAD_ARCHIVE")

    def test_oversized_unpacked_archive(self) -> None:
        self.replace_tar(bytes(tool.MAX_TAR_BYTES + 1))
        self.assert_input_error("TOO_LARGE")

    def replace_member(self, path: str, data: bytes) -> None:
        """Replace one file and update both the member and archive hashes."""
        members = []
        for info, content in self.members():
            if info.name == tool.PREFIX + path:
                info.size, content = len(data), data
            members.append((info, content))
        files = json.loads(self.manifest.read_text(encoding="utf-8"))["files"]
        entry = next(entry for entry in files if entry["path"] == path)
        entry.update(bytes=len(data), sha256=hashlib.sha256(data).hexdigest())
        self.edit_manifest(files=files)
        self.replace_tar(_tar(members))

    def test_verify_checks_asset_references(self) -> None:
        self.replace_member("app.mjs", b'import "https://cdn.example/a.js";')
        self.assert_findings("EXTERNAL_URL")

    def test_verify_refuses_missing_classic_script(self) -> None:
        self.replace_member("lib/start.js", b'const LIBRARY = ["hex", "disk-only"];')
        self.assert_findings("MISSING_ASSET")

    def test_verify_requires_offline_csp(self) -> None:
        self.replace_member("index.html", FILES["index.html"].replace(PAGE_CSP, "").encode("utf-8"))
        self.assert_findings("CSP")

    def test_earlier_manifest_without_license_still_verifies(self) -> None:
        files = json.loads(self.manifest.read_text(encoding="utf-8"))["files"]
        self.edit_manifest(files=[entry for entry in files if entry["path"] != "LICENSE"])
        self.replace_tar(_tar([(info, data) for info, data in self.members() if info.name != tool.PREFIX + "LICENSE"]))
        returncode, report = self.verify()
        self.assertEqual(returncode, 0, report)

    def assert_input_error(self, code: str) -> None:
        returncode, report = self.verify()
        self.assertEqual(returncode, 2, report)
        self.assertEqual(report["status"], "ERROR")
        self.assertTrue(report["error"].startswith(code), report)

    def assert_malformed(self, text: str) -> None:
        self.manifest.write_text(text, encoding="utf-8")
        self.assert_input_error("MANIFEST")

    def test_duplicate_manifest_key(self) -> None:
        text = self.manifest.read_text(encoding="utf-8")
        self.assert_malformed(text.replace("{", '{\n  "schema": "glaux.recovery-web-bundle.v1",', 1))
        self.assert_malformed(text.replace('"path":', '"path": "LICENSE", "path":', 1))

    def test_malformed_manifests(self) -> None:
        good = json.loads(self.manifest.read_text(encoding="utf-8"))
        first, rest = good["files"][0], good["files"][1:]
        cases = {
            "extra field": {**good, "extra": 1},
            "missing field": {key: value for key, value in good.items() if key != "version"},
            "short hash": {**good, "archive_sha256": "ab"},
            "uppercase hash": {**good, "archive_sha256": "A" * 64},
            "float size": {**good, "archive_bytes": float(good["archive_bytes"])},
            "negative size": {**good, "archive_bytes": -1},
            "wrong filename": {**good, "archive_filename": "../" + tool.ARCHIVE_NAME},
            "invalid version": {**good, "version": "release/v1"},
            "boolean file size": {**good, "files": [{**first, "bytes": True}, *rest]},
            "bad file hash": {**good, "files": [{**first, "sha256": "Z" * 64}, *rest]},
            "extra file field": {**good, "files": [{**first, "additional": 1}, *rest]},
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


class CallArgumentEndTest(unittest.TestCase):
    def test_comments_before_the_end_of_an_argument(self) -> None:
        for end in (")", ", done)"):
            source = f'load("a.js" /* c */ // line\n {end}'
            with self.subTest(source=source):
                self.assertTrue(tool._is_call_argument_end(source, source.index(" /*")))
                self.assertEqual(tool._js_references(source), [("a.js", False, True)])

    def test_unterminated_block_comment_is_not_complete(self) -> None:
        source = 'load("a.js" /* )'
        self.assertFalse(tool._is_call_argument_end(source, source.index(" /*")))
        self.assertEqual(tool._js_references(source), [("a.js", False, False)])

    def test_long_comment_runs_take_linear_time(self) -> None:
        # These inputs made the earlier regular expression backtrack exponentially.
        for tail in ("//" * 5000 + "x", "/*" + "*//*" * 5000):
            with self.subTest(start=tail[:8]):
                self.assertFalse(tool._is_call_argument_end(tail, 0))
                self.assertEqual(tool._js_references('load("a.js"' + tail), [("a.js", False, False)])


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
            with tarfile.open(out / tool.ARCHIVE_NAME, mode="r:gz") as tar:
                self.assertEqual(tar.extractfile(tool.PREFIX + "LICENSE").read(), (REPO_ROOT / "LICENSE").read_bytes())

        library = REPO_ROOT / "apps" / "recovery-web" / "lib"
        top_level = {"LICENSE", "index.html", "styles.css", "app.mjs", "README.md"}
        self.assertEqual(top_level | {f"lib/{p.name}" for p in library.glob("*.js")}, paths)
        # Every library file that the page loads from disk is in the bundle.
        start = (REPO_ROOT / "apps" / "recovery-web" / "lib" / "start.js").read_text(encoding="utf-8")
        names = _library_names(self, start)
        self.assertTrue(names)
        self.assertLessEqual({f"lib/{name}.js" for name in names}, paths)


if __name__ == "__main__":
    unittest.main()
