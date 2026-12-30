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

Builds ship the repository's MIT LICENSE. Verification also accepts older
v1 manifests without LICENSE. The reference checks cover static assets and
literal JavaScript resource loads. JavaScript can compute URLs at runtime,
including the RPC endpoints the app uses when the user requests chain data.
"""

import argparse
import hashlib
import io
import json
import os
import posixpath
import re
import stat
import struct
import sys
import tarfile
import tempfile
import zlib
from html.parser import HTMLParser
from pathlib import Path
from urllib.parse import unquote

TOOL = "package_recovery_web"
SCHEMA = "glaux.recovery-web-bundle.v1"
ARCHIVE_NAME = "glaux-recovery-web.tar.gz"
MANIFEST_NAME = "glaux-recovery-web-manifest.json"
PREFIX = "glaux-recovery-web/"
DEFAULT_VERSION = "unversioned"

TOP_FILES = frozenset({"index.html", "styles.css", "app.mjs", "README.md"})
REQUIRED_FILES = TOP_FILES | {"lib/start.js"}
LICENSE_FILE = "LICENSE"
LIB_FILE = re.compile(r"lib/[A-Za-z0-9_][A-Za-z0-9_.-]{0,63}\.js")
TEMP_SUFFIXES = ("~", ".swp", ".swo", ".swx", ".tmp", ".bak", ".orig", ".pyc")

#: Far above the size of the app; bounds the memory that untrusted input can take.
MAX_TAR_BYTES = 16 * 1024 * 1024
MAX_ARCHIVE_BYTES = MAX_TAR_BYTES + 64 * 1024
MAX_MANIFEST_BYTES = 1024 * 1024
TAR_BLOCK = tarfile.BLOCKSIZE
TAR_END = bytes(2 * TAR_BLOCK)

MANIFEST_KEYS = frozenset({"schema", "version", "archive_filename", "archive_sha256", "archive_bytes", "files"})
FILE_KEYS = frozenset({"path", "bytes", "sha256"})
VERSION_TAG = re.compile(r"[A-Za-z0-9][A-Za-z0-9._+-]{0,63}")
SHA256_HEX = re.compile(r"[0-9a-f]{64}")

OFFLINE_CSP = (
    "default-src 'none'", "script-src 'self' file:", "style-src 'self' file:", "img-src data:",
    "connect-src https: http://localhost:* http://127.0.0.1:*", "base-uri 'none'", "form-action 'none'",
)
# HTMLParser accepts `==` and Unicode spaces between attributes. Browsers then see no policy at all.
CSP_TAG = re.compile(
    r"""<meta(?:[ \t\r\n\f]+(?:http-equiv|content)=(?:"[^"]*"|'[^']*'|[a-z-]+))+[ \t\r\n\f]*/?>""", re.IGNORECASE
)
# Browsers and some HTMLParser versions end these comments and sections at different places.
AMBIGUOUS_COMMENT = re.compile(r"<!---?>|--!>|--\s+>|<!\[")
FETCHING_ATTRIBUTES = frozenset({"src", "poster", "background"})
FETCHING_HREF_TAGS = frozenset({"link", "use", "image", "feimage", "script", "mpath", "textpath"})
SVG_CSS_ATTRIBUTES = frozenset(
    {"fill", "stroke", "filter", "mask", "clip-path", "marker-start", "marker-mid", "marker-end"}
)
URL_SCHEME = re.compile(r"[a-zA-Z][a-zA-Z0-9+.-]*:")
ASCII_CONTROLS = "".join(map(chr, range(33)))
SRCSET_URL = re.compile(r"[\t\n\f\r ,]*([^\t\n\f\r ]+)")
SRCSET_DESCRIPTOR = re.compile(r"(?:\([^)]*\)|[^,(])*[,]?")

# CSS hex escapes consume up to six digits and one optional whitespace character.
CSS_ESCAPE = r"\\(?:[0-9a-fA-F]{1,6}(?:(?<=\\[0-9a-fA-F]{6})|(?![0-9a-fA-F]))(?:\r\n|[\t\n\f\r ])?|\r\n|[^0-9a-fA-F])"
CSS_STRING = r"""(?:"(?:\\[\s\S]|[^"\\])*"|'(?:\\[\s\S]|[^'\\])*')"""
CSS_WORD = rf"(?:{CSS_ESCAPE}|[\w@-])+"
CSS_TOKENS = re.compile(rf"/\*[\s\S]*?\*/|{CSS_STRING}|{CSS_WORD}|[^\s]")
CSS_URL = re.compile(rf"""\s*({CSS_STRING}|(?:{CSS_ESCAPE}|[^\s"'()\\])+)\s*\)""")
CSS_UNESCAPE = re.compile(r"\\(?:([0-9a-fA-F]{1,6})(?:\r\n|[\t\n\f\r ])?|(\r\n|[\s\S]))")

JS_TOKENS = re.compile(
    r"""//[^\r\n\u2028\u2029]*|/\*[\s\S]*?\*/|"(?:\\[\s\S]|[^"\\])*"|'(?:\\[\s\S]|[^'\\])*'"""
    r"""|\x60(?:\\[\s\S]|[^\\\x60])*\x60|[\w$]+|[^\s]"""
)
JS_REGEX = re.compile(r"/(?:\\.|\[(?:\\.|[^\]\\\r\n])*\]|[^/\\[\r\n])+/[a-z]*")
JS_UNESCAPE = re.compile(
    r"\\(?:x([0-9a-fA-F]{2})|u(?:\{([0-9a-fA-F]{1,6})\}|([0-9a-fA-F]{4}))|(\r\n|[\s\S]))"
)
JS_ESCAPED_CHARS = {"n": "\n", "r": "\r", "t": "\t", "b": "\b", "f": "\f", "v": "\v", "0": "\0"}
JS_REGEX_CONTEXT = frozenset({"", "(", "[", ",", "=", "!", ":", "?", ";", "{", "return", "throw", ">"})
JS_LOADERS = frozenset(
    {
        "import", "importScripts", "load", "fetch", "Worker", "SharedWorker", "URL",
        "WebSocket", "EventSource", "sendBeacon",
    }
)


class InputError(Exception):
    """A usage or input problem that ends a run with exit code 2."""


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _is_runtime_path(path: str) -> bool:
    return path in TOP_FILES or LIB_FILE.fullmatch(path) is not None


def _css_unescape(text: str) -> str:
    def replace(match: re.Match[str]) -> str:
        hex_digits, literal = match.groups()
        if hex_digits is None:
            return "" if literal in ("\r\n", "\r", "\n", "\f") else literal
        code = int(hex_digits, 16)
        return chr(code) if 0 < code <= 0x10FFFF and not 0xD800 <= code <= 0xDFFF else "\ufffd"

    return CSS_UNESCAPE.sub(replace, text)


def _css_references(css: str) -> list[str]:
    references: list[str] = []
    functions: list[str] = []
    previous = ""
    previous_end = 0
    skip = 0
    for match in CSS_TOKENS.finditer(css):
        token = match[0]
        if match.start() < skip or token.startswith("/*"):
            continue
        if token.startswith(("'", '"')):
            function = functions[-1] if functions else ""
            # A comment before the quote stops CSS_URL from matching, so `url(` can reach this branch.
            if (
                previous == "@import"
                or (previous == "(" and function == "url")
                or (previous in ("(", ",") and function in ("image-set", "-webkit-image-set"))
            ):
                references.append(_css_unescape(token[1:-1]))
        elif token == "(":
            argument = CSS_URL.match(css, match.end()) if previous == "url" and previous_end == match.start() else None
            if argument is None:
                functions.append(previous)
            else:
                value = argument[1]
                references.append(_css_unescape(value[1:-1] if value.startswith(("'", '"')) else value))
                skip = argument.end()
        elif token == ")" and functions:
            functions.pop()
        previous = _css_unescape(token).lower()
        previous_end = match.end()
    return references


def _js_unescape(text: str) -> str:
    def replace(match: re.Match[str]) -> str:
        hex_byte, code_point, hex_unit, literal = match.groups()
        if literal is not None:
            return "" if literal in ("\r\n", "\r", "\n", "\u2028", "\u2029") else JS_ESCAPED_CHARS.get(literal, literal)
        code = int(hex_byte or code_point or hex_unit, 16)
        return chr(code) if code <= 0x10FFFF else "\ufffd"

    return JS_UNESCAPE.sub(replace, text)


def _is_call_argument_end(source: str, offset: int) -> bool:
    """Tell whether `,` or `)` follows `offset`, past whitespace and comments, in linear time."""
    while offset < len(source):
        if source[offset].isspace():
            offset += 1
        elif source.startswith("//", offset):
            while offset < len(source) and source[offset] not in "\r\n\u2028\u2029":
                offset += 1
        elif source.startswith("/*", offset):
            end = source.find("*/", offset + 2)
            if end == -1:
                return False
            offset = end + 2
        else:
            break
    return offset < len(source) and source[offset] in (",", ")")


def _js_references(source: str) -> list[tuple[str, bool, bool]]:
    """Return literal loads with flags for module resolution and complete local paths."""
    references: list[tuple[str, bool, bool]] = []
    groups: list[str] = []
    previous = before_previous = ""
    skip = 0
    for match in JS_TOKENS.finditer(source):
        token = match[0]
        if match.start() < skip or token.startswith(("//", "/*")):
            continue
        if token == "/" and previous in JS_REGEX_CONTEXT:
            regex = JS_REGEX.match(source, match.start())
            if regex is not None:
                skip = regex.end()
                token = "<regex>"
        in_call = previous == "(" and before_previous in JS_LOADERS
        is_module = previous in ("import", "from") or (in_call and before_previous == "import")
        is_assignment = previous == "=" and before_previous in ("src", "href")
        xhr_url = previous == "," and groups and groups[-1] == "open-url"
        if (is_module or in_call or is_assignment or xhr_url) and token[0] in ("'", '"', "\x60"):
            value = token[1:-1]
            complete = not in_call or _is_call_argument_end(source, match.end())
            if token[0] == "\x60":
                value, *substitution = re.split(r"(?<!\\)\$\{", value, maxsplit=1)
                complete = complete and not substitution
            references.append((_js_unescape(value), is_module, complete and (is_module or before_previous == "load")))
        if token in ("(", "[", "{"):
            # XMLHttpRequest.open takes its URL after the method, which can be an expression.
            groups.append("open-method" if token == "(" and previous == "open" and before_previous == "." else token)
        elif token in (")", "]", "}") and groups:
            groups.pop()
        elif token == "," and groups and groups[-1] in ("open-method", "open-url"):
            groups[-1] = "open-url" if groups[-1] == "open-method" else "("
        before_previous, previous = previous, token
    return references


def _srcset_urls(value: str) -> list[str]:
    urls: list[str] = []
    offset = 0
    while candidate := SRCSET_URL.match(value, offset):
        url = candidate[1]
        urls.append(url.rstrip(","))
        offset = candidate.end()
        if not url.endswith(","):
            offset = SRCSET_DESCRIPTOR.match(value, offset).end()
    return urls


class _PageReferences(HTMLParser):
    """Collect asset references. Links a user can choose to follow are allowed."""

    def __init__(self, *, main_page: bool) -> None:
        super().__init__()
        self.assets: list[str] = []
        self.scripts: list[tuple[str, bool, bool]] = []
        self.documents: list[str] = []
        self._raw_tag = ""
        self._main_page = main_page
        self._in_head = False
        self._has_csp = False

    def _check_csp_tag(self, tag: str, attributes: dict[str, str | None]) -> None:
        if tag == "meta" and (attributes.get("http-equiv") or "").lower() == "content-security-policy":
            directives = (part.strip(" \t\r\n\f") for part in (attributes.get("content") or "").split(";"))
            policy = sorted(re.sub(r"[ \t\r\n\f]+", " ", part) for part in directives if part)
            well_formed = CSP_TAG.fullmatch(self.get_starttag_text() or "") is not None
            if self._has_csp or not self._in_head or not well_formed or policy != sorted(OFFLINE_CSP):
                raise InputError("CSP: index.html must use the offline policy once at the start of its head")
            self._has_csp = True
        elif not self._has_csp:
            if tag == "head":
                self._in_head = True
            elif tag != "html" and not (self._in_head and tag == "meta" and attributes.keys() == {"charset"}):
                raise InputError("CSP: index.html must declare the offline policy before loading assets")

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        attributes = dict(reversed(attrs))  # The first spelling of a duplicate HTML attribute wins.
        if self._main_page:
            self._check_csp_tag(tag, attributes)
        if tag in ("style", "script"):
            self._raw_tag = tag
        if tag == "script" and (attributes.get("type") or "").strip().lower() == "importmap":
            raise InputError("UNSUPPORTED_REFERENCE: import maps change module resolution")
        for name, value in attrs:
            value = value or ""
            if (
                name in FETCHING_ATTRIBUTES
                or (name == "data" and tag == "object")
                or (name in ("href", "xlink:href") and tag in FETCHING_HREF_TAGS)
            ):
                self.assets.append(value)
            elif name == "href" and value and tag == "base":
                raise InputError("UNSUPPORTED_REFERENCE: a base element changes asset resolution")
            elif name in ("srcset", "imagesrcset"):
                self.assets.extend(_srcset_urls(value))
            elif name == "style" or name in SVG_CSS_ATTRIBUTES:
                self.assets.extend(_css_references(value))
            elif name.startswith("on"):
                self.scripts.extend(_js_references(value))
            elif name == "srcdoc" and tag == "iframe":
                self.documents.append(value)
        if tag == "meta" and (attributes.get("http-equiv") or "").strip().lower() == "refresh":
            refresh = re.split(r"[;,]", attributes.get("content") or "", maxsplit=1)
            if len(refresh) == 2:
                target = re.sub(r"^\s*url\s*=\s*", "", refresh[1], flags=re.IGNORECASE)
                self.assets.append(target.strip(" \t'\""))

    def handle_endtag(self, tag: str) -> None:
        if self._main_page and not self._has_csp and tag != "meta":
            raise InputError("CSP: index.html ended an element before declaring the offline policy")
        if tag == self._raw_tag:
            self._raw_tag = ""

    def handle_data(self, data: str) -> None:
        if self._main_page and not self._has_csp and data.strip(" \t\r\n\f"):
            raise InputError("CSP: index.html has content before the offline policy")
        if self._raw_tag == "style":
            self.assets.extend(_css_references(data))
        elif self._raw_tag == "script":
            self.scripts.extend(_js_references(data))

    def close(self) -> None:
        super().close()
        if self._main_page and not self._has_csp:
            raise InputError("CSP: index.html is missing the offline policy")


def _check_reference(
    path: str, url: str, files: dict[str, bytes], *, module: bool = False, local: bool = True
) -> None:
    cleaned = re.sub(r"[\t\r\n]", "", url).strip(ASCII_CONTROLS).replace("\\", "/")
    scheme = URL_SCHEME.match(cleaned)
    if scheme is not None and scheme[0].lower() in ("data:", "blob:"):
        return
    if scheme is not None or cleaned.startswith("//"):
        raise InputError(f"EXTERNAL_URL: {path!r} loads {url!r}")
    if not local or not cleaned or cleaned.startswith(("#", "?")):
        return
    if module and not cleaned.startswith(("./", "../", "/")):
        raise InputError(f"MISSING_ASSET: {path!r} imports {url!r}")
    relative = unquote(re.split(r"[?#]", cleaned, maxsplit=1)[0])
    base = posixpath.dirname(path) if module or path.endswith(".css") else ""
    target = posixpath.normpath(posixpath.join(base, relative))
    if target not in files:
        raise InputError(f"MISSING_ASSET: {path!r} loads {url!r}")


def _check_content(path: str, data: bytes, files: dict[str, bytes]) -> None:
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise InputError(f"BINARY: {path!r} is not UTF-8 text") from exc
    if "\0" in text:
        raise InputError(f"BINARY: {path!r} holds a NUL byte")
    assets: list[str] = []
    scripts: list[tuple[str, bool, bool]] = []
    if path.endswith(".html"):
        documents = [(text.removeprefix("\ufeff"), True)]
        while documents:
            document, main_page = documents.pop()
            if AMBIGUOUS_COMMENT.search(document):
                raise InputError(
                    f"AMBIGUOUS_COMMENT: {path!r} has a comment that HTML parsers can end at different places"
                )
            parser = _PageReferences(main_page=main_page)
            parser.feed(document)
            parser.close()
            assets.extend(parser.assets)
            scripts.extend(parser.scripts)
            documents.extend((embedded, False) for embedded in parser.documents)
    elif path.endswith(".css"):
        assets = _css_references(text)
    elif path.endswith((".js", ".mjs")):
        scripts = _js_references(text)
    for url in assets:
        _check_reference(path, url, files)
    for url, module, local in scripts:
        _check_reference(path, url, files, module=module, local=local)


def _check_classic_library(contents: dict[str, bytes]) -> None:
    # lib/start.js builds these paths at runtime for file://, so the module import scan cannot find them.
    path = "lib/start.js"
    source = [match[0] for match in JS_TOKENS.finditer(contents[path].decode("utf-8"))
              if not match[0].startswith(("//", "/*"))]
    invalid = (
        "CLASSIC_LIBRARY: lib/start.js must declare `const LIBRARY` once, as a nonempty array of "
        "distinct literal library names that ends with `];`"
    )
    declarations = [index for index in range(len(source)) if source[index : index + 2] == ["const", "LIBRARY"]]
    if len(declarations) != 1 or source[declarations[0] + 2 : declarations[0] + 4] != ["=", "["]:
        raise InputError(invalid)
    tokens = iter(source[declarations[0] + 4 :])
    names: list[str] = []
    for token in tokens:
        if token == "]":
            break
        name = f"lib/{token[1:-1]}.js"
        if token[0] not in ("'", '"') or not LIB_FILE.fullmatch(name) or name in names:
            raise InputError(invalid)
        names.append(name)
        separator = next(tokens, None)
        if separator == "]":
            break
        if separator != ",":
            raise InputError(invalid)
    else:
        raise InputError(invalid)
    # Anything but `;` here, such as `.concat(...)`, could add names that this scan does not see.
    if not names or next(tokens, None) != ";":
        raise InputError(invalid)
    for name in names:
        _check_reference(path, f"./{name}", contents)


def _check_contents(contents: dict[str, bytes]) -> None:
    for path, data in contents.items():
        _check_content(path, data, contents)
    _check_classic_library(contents)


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
    remaining = MAX_TAR_BYTES // tarfile.RECORDSIZE * tarfile.RECORDSIZE - len(TAR_END)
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
            data = _read_limited(entry, remaining - TAR_BLOCK)
            remaining -= TAR_BLOCK + _padded_size(len(data))
            contents[path] = data

    missing = sorted(REQUIRED_FILES - contents.keys())
    if missing:
        raise InputError(f"MISSING_FILE: {', '.join(missing)}")
    license_path = root / LICENSE_FILE
    if license_path.is_symlink():
        raise InputError(f"SYMLINK: {LICENSE_FILE!r}")
    contents[LICENSE_FILE] = _read_limited(license_path, remaining - TAR_BLOCK)
    _check_contents(contents)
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


def _padded_size(size: int) -> int:
    return (size + TAR_BLOCK - 1) // TAR_BLOCK * TAR_BLOCK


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


def _write_atomically(path: Path, data: bytes) -> None:
    temporary: Path | None = None
    try:
        with tempfile.NamedTemporaryFile(
            "wb", dir=path.parent, prefix=f".{path.name}.", suffix=".tmp", delete=False
        ) as stream:
            temporary = Path(stream.name)
            stream.write(data)
            stream.flush()
            os.fsync(stream.fileno())
        os.chmod(temporary, 0o644)
        os.replace(temporary, path)
        temporary = None
    finally:
        if temporary is not None:
            temporary.unlink(missing_ok=True)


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
    manifest_data = (json.dumps(manifest, indent=2, sort_keys=True) + "\n").encode("utf-8")
    if len(manifest_data) > MAX_MANIFEST_BYTES:
        raise InputError("TOO_LARGE: the bundle manifest exceeds the size limit")
    out_dir.mkdir(parents=True, exist_ok=True)
    _write_atomically(out_dir / ARCHIVE_NAME, archive)
    _write_atomically(out_dir / MANIFEST_NAME, manifest_data)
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
    if limit < 0:
        raise InputError(f"TOO_LARGE: {str(path)!r}")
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
        path = entry["path"]
        _require(isinstance(path, str) and (path == LICENSE_FILE or _is_runtime_path(path)), "bad file path")
        _require(_is_count(entry["bytes"]), "bad file byte count")
        _require(_is_digest(entry["sha256"]), "bad file sha256")
        paths.append(entry["path"])
    _require(paths == sorted(set(paths)), "file paths are not unique and sorted")
    _require(REQUIRED_FILES <= set(paths), "a required file is not listed")
    return manifest


def _check_members(raw: bytes, expected: dict[str, dict]) -> list[str]:
    """Compare every tar member with the manifest without extracting to disk."""
    findings: list[str] = []
    seen: set[str] = set()
    contents: dict[str, bytes] = {}
    offset = 0
    # Read each physical header. TarFile iteration interprets extension records
    # and can stop at an invalid header as though it had reached EOF.
    while raw[offset : offset + TAR_BLOCK] != TAR_END[:TAR_BLOCK]:
        header = raw[offset : offset + TAR_BLOCK]
        member = tarfile.TarInfo.frombuf(header, "utf-8", "surrogateescape")
        start = offset + TAR_BLOCK
        offset = start + _padded_size(member.size)
        if member.size < 0 or offset > len(raw):
            raise InputError("BAD_ARCHIVE: invalid tar member size")
        name = member.name
        if name in seen:
            findings.append(f"DUPLICATE_MEMBER: {name!r}")
            continue
        seen.add(name)
        if name.startswith("/") or ".." in name.split("/"):
            findings.append(f"UNSAFE_PATH: {name!r}")
        elif member.type != tarfile.REGTYPE:
            findings.append(f"NOT_REGULAR: {name!r}")
        elif not name.startswith(PREFIX) or name.removeprefix(PREFIX) not in expected:
            findings.append(f"UNEXPECTED_MEMBER: {name!r}")
        else:
            metadata = (member.mode, member.uid, member.gid, member.uname, member.gname, member.mtime)
            if metadata != (0o644, 0, 0, "", "", 0) or member.linkname:
                findings.append(f"METADATA: {name!r}")
            path = name.removeprefix(PREFIX)
            entry = expected[path]
            data = raw[start : start + member.size]
            contents[path] = data
            if len(data) != entry["bytes"]:
                findings.append(f"MEMBER_SIZE: {name!r}")
            if _sha256(data) != entry["sha256"]:
                findings.append(f"MEMBER_SHA256: {name!r}")
        if any(raw[start + member.size : offset]):
            findings.append(f"MEMBER_PADDING: {name!r}")
    findings += [f"MISSING_MEMBER: {PREFIX + path!r}" for path in expected if PREFIX + path not in seen]
    if raw[offset : offset + len(TAR_END)] != TAR_END:
        raise InputError("BAD_ARCHIVE: missing tar end blocks")
    if any(raw[offset + len(TAR_END) :]):
        findings.append("TRAILING_DATA: the archive holds data after its last member")
    elif len(raw) % TAR_BLOCK:
        raise InputError("BAD_ARCHIVE: partial tar block")
    if not findings:
        if list(contents) != list(expected):
            findings.append("MEMBER_ORDER: the archive members are not sorted")
        try:
            _check_contents(contents)
        except InputError as exc:
            findings.append(str(exc))
    return findings


def _gunzip(archive: bytes) -> bytes:
    stream = zlib.decompressobj(wbits=31)
    raw = stream.decompress(archive, MAX_TAR_BYTES + 1)
    if len(raw) > MAX_TAR_BYTES:
        raise InputError("TOO_LARGE: the unpacked archive exceeds the bundle size limit")
    if not stream.eof or stream.unused_data:
        raise InputError("BAD_ARCHIVE: expected one complete gzip stream")
    return raw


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
            raw = _gunzip(archive)
            findings = _check_members(raw, {entry["path"]: entry for entry in manifest["files"]})
        except (zlib.error, tarfile.TarError, ValueError) as exc:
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
