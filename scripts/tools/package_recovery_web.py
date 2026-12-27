# SPDX-License-Identifier: MIT
"""Build and verify a reproducible offline bundle of `apps/recovery-web/`.

Usage::

    package_recovery_web.py build --root DIR --out-dir DIR [--version TAG] [--json]
    package_recovery_web.py verify --archive TAR_GZ --manifest MANIFEST_JSON [--json]

Exit codes: 0 built or VERIFIED, 1 the bundle does not match its manifest,
2 usage error or malformed input. The tool uses the standard library only and
needs neither git nor a network, so this one file is enough to verify a bundle.

A successful `verify` shows that the archive matches the manifest. It does not
show who made either of them: compare `archive_sha256` with a value from a
source you trust, or rebuild the bundle from source you have reviewed.
"""

import argparse
import gzip
import hashlib
import io
import json
import re
import stat
import struct
import sys
import tarfile
import zlib
from html.parser import HTMLParser
from pathlib import Path

TOOL = "package_recovery_web"
SCHEMA = "glaux.recovery-web-bundle.v1"
ARCHIVE_NAME = "glaux-recovery-web.tar.gz"
MANIFEST_NAME = "glaux-recovery-web-manifest.json"
PREFIX = "glaux-recovery-web/"
DEFAULT_VERSION = "unversioned"

TOP_FILES = frozenset({"index.html", "styles.css", "app.mjs", "README.md"})
REQUIRED_FILES = TOP_FILES | {"lib/start.js"}
LIB_FILE = re.compile(r"lib/[A-Za-z0-9_][A-Za-z0-9_.-]{0,63}\.js")
TEMP_SUFFIXES = ("~", ".swp", ".swo", ".swx", ".tmp", ".bak", ".orig", ".pyc")

#: Far above the size of the app; bounds the memory that untrusted input can take.
MAX_TAR_BYTES = 16 * 1024 * 1024
MAX_ARCHIVE_BYTES = MAX_TAR_BYTES + 64 * 1024
MAX_MANIFEST_BYTES = 1024 * 1024

MANIFEST_KEYS = frozenset({"schema", "version", "archive_filename", "archive_sha256", "archive_bytes", "files"})
FILE_KEYS = frozenset({"path", "bytes", "sha256"})
VERSION_TAG = re.compile(r"[A-Za-z0-9][A-Za-z0-9._+-]{0,63}")
SHA256_HEX = re.compile(r"[0-9a-f]{64}")

FETCHING_ATTRIBUTES = frozenset({"src", "srcset", "poster", "data", "background"})
FETCHING_HREF_TAGS = frozenset({"link", "base", "use", "image"})
CSS_REFERENCE = re.compile(
    r"""(?:@import\s*(?:url\(\s*)?|url\(\s*)(?:"([^"]*)"|'([^']*)'|([^\s"');]+))""", re.IGNORECASE
)


class InputError(Exception):
    """A usage or input problem that ends a run with exit code 2."""


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _is_runtime_path(path: str) -> bool:
    return path in TOP_FILES or LIB_FILE.fullmatch(path) is not None


def _is_external(url: str) -> bool:
    """True if a browser would load `url` from another host."""
    # Browsers drop tabs and line breaks, trim spaces and controls, and read "\" as "/".
    cleaned = re.sub(r"[\t\r\n]", "", url).strip("".join(map(chr, range(33))))
    return cleaned.replace("\\", "/").lower().startswith(("http:", "https:", "//"))


def _external_css(css: str) -> list[str]:
    css = re.sub(r"/\*.*?\*/", " ", css, flags=re.DOTALL)
    return [url for groups in CSS_REFERENCE.findall(css) for url in groups if url and _is_external(url)]


class _ExternalReferences(HTMLParser):
    """Collect the external resources that an HTML page would load. Plain links are allowed."""

    def __init__(self) -> None:
        super().__init__()
        self.found: list[str] = []
        self._in_style = False

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        self._in_style = tag == "style"
        for name, value in attrs:
            value = value or ""
            if name in FETCHING_ATTRIBUTES or (name in ("href", "xlink:href") and tag in FETCHING_HREF_TAGS):
                candidates = value.split(",") if name == "srcset" else [value]
                self.found += [url for url in candidates if _is_external(url)]
            elif name == "style":
                self.found += _external_css(value)

    def handle_endtag(self, tag: str) -> None:
        if tag == "style":
            self._in_style = False

    def handle_data(self, data: str) -> None:
        if self._in_style:
            self.found += _external_css(data)


def _check_content(path: str, data: bytes) -> None:
    """Refuse binary content and external resources in HTML or CSS."""
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise InputError(f"BINARY: {path!r} is not UTF-8 text") from exc
    if "\0" in text:
        raise InputError(f"BINARY: {path!r} holds a NUL byte")
    found: list[str] = []
    if path.endswith(".html"):
        parser = _ExternalReferences()
        parser.feed(text)
        parser.close()
        found = parser.found
    elif path.endswith(".css"):
        found = _external_css(text)
    if found:
        raise InputError(f"EXTERNAL_URL: {path!r} loads {found[0]!r}")


def collect(root: Path) -> dict[str, bytes]:
    """Return the shipped files of the app under `root`, keyed by POSIX path relative to the app.

    `test/`, `__pycache__`, hidden files and editor temporary files are left
    out. Any other file that is not a known runtime file is an error.
    """
    app = root / "apps" / "recovery-web"
    for directory in (root / "apps", app):
        if directory.is_symlink():
            raise InputError(f"SYMLINK: {str(directory)!r}")
    if not app.is_dir():
        raise InputError(f"NO_APP: {str(app)!r} is not a directory")

    contents: dict[str, bytes] = {}
    pending = [app]
    while pending:
        for entry in sorted(pending.pop().iterdir()):
            name = entry.name
            path = entry.relative_to(app).as_posix()
            temporary = name.endswith(TEMP_SUFFIXES) or (name.startswith("#") and name.endswith("#"))
            if path == "test" or name == "__pycache__" or name.startswith(".") or temporary:
                continue
            mode = entry.lstat().st_mode
            if stat.S_ISLNK(mode):
                raise InputError(f"SYMLINK: {path!r}")
            if stat.S_ISDIR(mode):
                pending.append(entry)
                continue
            if not stat.S_ISREG(mode) or not _is_runtime_path(path):
                raise InputError(f"UNEXPECTED_FILE: {path!r}")
            data = entry.read_bytes()
            _check_content(path, data)
            contents[path] = data

    missing = sorted(REQUIRED_FILES - contents.keys())
    if missing:
        raise InputError(f"MISSING_FILE: {', '.join(missing)}")
    return {path: contents[path] for path in sorted(contents)}


def _tar_bytes(contents: dict[str, bytes]) -> bytes:
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w", format=tarfile.USTAR_FORMAT) as tar:
        for path in sorted(contents):
            info = tarfile.TarInfo(PREFIX + path)
            info.size = len(contents[path])
            info.mode = 0o644
            info.mtime = info.uid = info.gid = 0
            info.uname = info.gname = ""
            tar.addfile(info, io.BytesIO(contents[path]))
    return buffer.getvalue()


def _gzip_stored(data: bytes) -> bytes:
    """Wrap `data` in a gzip stream of stored (uncompressed) deflate blocks.

    Compressed output can differ between zlib builds. Stored blocks of a fixed
    size have one encoding, so the bytes do not depend on the zlib in use.
    """
    blocks = [data[start : start + 0xFFFF] for start in range(0, len(data), 0xFFFF)] or [b""]
    # Magic, deflate, no flags, mtime 0, no extra flags, unknown operating system.
    parts = [b"\x1f\x8b\x08\x00\x00\x00\x00\x00\x00\xff"]
    for index, block in enumerate(blocks):
        final = index == len(blocks) - 1
        parts.append(struct.pack("<BHH", final, len(block), len(block) ^ 0xFFFF) + block)
    parts.append(struct.pack("<II", zlib.crc32(data), len(data) & 0xFFFFFFFF))
    return b"".join(parts)


def build(root: Path, out_dir: Path, version: str) -> dict:
    """Write the archive and its manifest to `out_dir` and return a report."""
    if VERSION_TAG.fullmatch(version) is None:
        raise InputError(f"VERSION: {version!r} is not a valid tag")
    if out_dir.resolve().is_relative_to((root / "apps" / "recovery-web").resolve()):
        raise InputError("OUT_DIR: the output directory must be outside the app")
    contents = collect(root)
    raw = _tar_bytes(contents)
    if len(raw) > MAX_TAR_BYTES:
        raise InputError("TOO_LARGE: the app exceeds the bundle size limit")
    archive = _gzip_stored(raw)
    manifest = {
        "schema": SCHEMA,
        "version": version,
        "archive_filename": ARCHIVE_NAME,
        "archive_sha256": _sha256(archive),
        "archive_bytes": len(archive),
        "files": [{"path": path, "bytes": len(data), "sha256": _sha256(data)} for path, data in contents.items()],
    }
    out_dir.mkdir(parents=True, exist_ok=True)
    (out_dir / ARCHIVE_NAME).write_bytes(archive)
    (out_dir / MANIFEST_NAME).write_bytes((json.dumps(manifest, indent=2, sort_keys=True) + "\n").encode("utf-8"))
    return {
        "status": "BUILT",
        "archive": str(out_dir / ARCHIVE_NAME),
        "manifest": str(out_dir / MANIFEST_NAME),
        "archive_sha256": manifest["archive_sha256"],
        "archive_bytes": manifest["archive_bytes"],
        "version": version,
        "files": len(contents),
    }


def _read_limited(path: Path, limit: int) -> bytes:
    if not path.is_file():
        raise InputError(f"NOT_A_FILE: {str(path)!r}")
    with path.open("rb") as handle:
        data = handle.read(limit + 1)
    if len(data) > limit:
        raise InputError(f"TOO_LARGE: {str(path)!r}")
    return data


def _unique_object(pairs: list[tuple[str, object]]) -> dict[str, object]:
    result: dict[str, object] = {}
    for key, value in pairs:
        if key in result:
            raise InputError(f"MANIFEST: duplicate key {key!r}")
        result[key] = value
    return result


def _require(condition: bool, detail: str) -> None:
    if not condition:
        raise InputError(f"MANIFEST: {detail}")


def _is_count(value: object) -> bool:
    return type(value) is int and value >= 0


def _is_digest(value: object) -> bool:
    return isinstance(value, str) and SHA256_HEX.fullmatch(value) is not None


def load_manifest(data: bytes) -> dict:
    """Decode a manifest and check its schema strictly."""
    try:
        manifest = json.loads(data.decode("utf-8"), object_pairs_hook=_unique_object)
    except (ValueError, RecursionError) as exc:
        raise InputError(f"MANIFEST: not valid JSON ({type(exc).__name__})") from exc
    _require(isinstance(manifest, dict) and manifest.keys() == MANIFEST_KEYS, "missing or extra fields")
    _require(manifest["schema"] == SCHEMA, "unknown schema")
    version = manifest["version"]
    _require(isinstance(version, str) and VERSION_TAG.fullmatch(version) is not None, "bad version")
    _require(manifest["archive_filename"] == ARCHIVE_NAME, "bad archive_filename")
    _require(_is_digest(manifest["archive_sha256"]), "bad archive_sha256")
    _require(_is_count(manifest["archive_bytes"]), "bad archive_bytes")
    _require(isinstance(manifest["files"], list), "files is not a list")
    paths: list[str] = []
    for entry in manifest["files"]:
        _require(isinstance(entry, dict) and entry.keys() == FILE_KEYS, "missing or extra fields in a file entry")
        _require(isinstance(entry["path"], str) and _is_runtime_path(entry["path"]), "bad file path")
        _require(_is_count(entry["bytes"]), "bad file byte count")
        _require(_is_digest(entry["sha256"]), "bad file sha256")
        paths.append(entry["path"])
    _require(paths == sorted(set(paths)), "file paths are not unique and sorted")
    _require(REQUIRED_FILES <= set(paths), "a required file is not listed")
    return manifest


def _check_members(tar: tarfile.TarFile, raw: bytes, expected: dict[str, dict]) -> list[str]:
    """Compare every tar member with the manifest without extracting to disk."""
    findings: list[str] = []
    seen: set[str] = set()
    end = 0
    for member in tar:
        name = member.name
        end = member.offset_data + (member.size + 511) // 512 * 512
        if name in seen:
            findings.append(f"DUPLICATE_MEMBER: {name!r}")
            continue
        seen.add(name)
        if name.startswith("/") or ".." in name.split("/"):
            findings.append(f"UNSAFE_PATH: {name!r}")
        elif member.type != tarfile.REGTYPE or member.pax_headers:
            findings.append(f"NOT_REGULAR: {name!r}")
        elif not name.startswith(PREFIX) or name.removeprefix(PREFIX) not in expected:
            findings.append(f"UNEXPECTED_MEMBER: {name!r}")
        else:
            metadata = (member.mode, member.uid, member.gid, member.uname, member.gname, member.mtime)
            if metadata != (0o644, 0, 0, "", "", 0):
                findings.append(f"METADATA: {name!r}")
            entry = expected[name.removeprefix(PREFIX)]
            data = tar.extractfile(member).read()
            if len(data) != entry["bytes"]:
                findings.append(f"MEMBER_SIZE: {name!r}")
            if _sha256(data) != entry["sha256"]:
                findings.append(f"MEMBER_SHA256: {name!r}")
    findings += [f"MISSING_MEMBER: {PREFIX + path!r}" for path in expected if PREFIX + path not in seen]
    # `tarfile` stops at the first end marker; other readers may go on.
    if any(raw[end:]):
        findings.append("TRAILING_DATA: the archive holds data after its last member")
    return findings


def verify(archive_path: Path, manifest_path: Path) -> dict:
    """Check the archive against the manifest and return a report."""
    manifest = load_manifest(_read_limited(manifest_path, MAX_MANIFEST_BYTES))
    archive = _read_limited(archive_path, MAX_ARCHIVE_BYTES)

    findings: list[str] = []
    if len(archive) != manifest["archive_bytes"]:
        findings.append("ARCHIVE_SIZE: the archive size does not match the manifest")
    if _sha256(archive) != manifest["archive_sha256"]:
        findings.append("ARCHIVE_SHA256: the archive hash does not match the manifest")

    # An archive that is not the one the manifest names is never parsed.
    if not findings:
        try:
            with gzip.GzipFile(fileobj=io.BytesIO(archive)) as stream:
                raw = stream.read(MAX_TAR_BYTES + 1)
            if len(raw) > MAX_TAR_BYTES:
                raise InputError("TOO_LARGE: the unpacked archive exceeds the bundle size limit")
            with tarfile.open(fileobj=io.BytesIO(raw), mode="r:") as tar:
                findings = _check_members(tar, raw, {entry["path"]: entry for entry in manifest["files"]})
        except (gzip.BadGzipFile, EOFError, zlib.error, tarfile.TarError, ValueError) as exc:
            raise InputError(f"BAD_ARCHIVE: {type(exc).__name__}") from exc

    if findings:
        return {"status": "FAILED", "findings": findings}
    return {
        "status": "VERIFIED",
        "archive_sha256": manifest["archive_sha256"],
        "version": manifest["version"],
        "files": len(manifest["files"]),
    }


def _parser() -> argparse.ArgumentParser:
    description = "Build and verify a reproducible offline bundle of apps/recovery-web/."
    parser = argparse.ArgumentParser(prog=TOOL, description=description, allow_abbrev=False)
    commands = parser.add_subparsers(dest="command", required=True)
    build_parser = commands.add_parser("build", allow_abbrev=False, help="write the archive and its manifest")
    build_parser.add_argument("--root", type=Path, required=True, help="directory that holds apps/recovery-web/")
    build_parser.add_argument("--out-dir", type=Path, required=True)
    build_parser.add_argument("--version", default=DEFAULT_VERSION)
    verify_parser = commands.add_parser("verify", allow_abbrev=False, help="check an archive against its manifest")
    verify_parser.add_argument("--archive", type=Path, required=True)
    verify_parser.add_argument("--manifest", type=Path, required=True)
    for command in (build_parser, verify_parser):
        command.add_argument("--json", action="store_true", help="print one JSON object")
    return parser


def main(argv: list[str]) -> int:
    """Run the tool on `argv` (without the program name) and return its exit code."""
    args = _parser().parse_args(argv)
    try:
        if args.command == "build":
            report, code = build(args.root, args.out_dir, args.version), 0
        else:
            report = verify(args.archive, args.manifest)
            code = 0 if report["status"] == "VERIFIED" else 1
    except (InputError, OSError) as exc:
        report, code = {"status": "ERROR", "error": str(exc)}, 2

    if args.json:
        print(json.dumps(report, sort_keys=True))
    elif code == 0:
        print(f"{TOOL}: {report['status']} {report['files']} files, archive sha256 {report['archive_sha256']}")
    else:
        for line in report.get("findings", [report.get("error")]):
            print(f"{TOOL}: {line}", file=sys.stderr)
        print(f"{TOOL}: {report['status']}", file=sys.stderr)
    return code


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
