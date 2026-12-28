# SPDX-License-Identifier: MIT

from pathlib import Path

import pytest

from scripts.tools import package_recovery_web as tool

ROOT = Path(__file__).resolve().parents[3]


@pytest.mark.parametrize("symlink", [False, True])
def test_build_replaces_existing_outputs(tmp_path: Path, symlink: bool) -> None:
    out = tmp_path / "out"
    out.mkdir()
    archive = out / tool.ARCHIVE_NAME
    manifest = out / tool.MANIFEST_NAME
    previous = b"previous contents"
    target = tmp_path / "target"
    target.write_bytes(previous)
    for path in (archive, manifest):
        if symlink:
            path.symlink_to(target)
        else:
            path.write_bytes(previous)

    tool.build(ROOT, out, "v1.2.3")

    assert set(out.iterdir()) == {archive, manifest}
    assert all(path.is_file() and not path.is_symlink() for path in (archive, manifest))
    assert target.read_bytes() == previous
    assert tool.verify(archive, manifest)["status"] == "VERIFIED"


def test_build_cleans_temporary_output_on_replace_failure(tmp_path: Path) -> None:
    archive = tmp_path / tool.ARCHIVE_NAME
    archive.mkdir()

    with pytest.raises(OSError):
        tool.build(ROOT, tmp_path, "v1.2.3")

    assert set(tmp_path.iterdir()) == {archive}
