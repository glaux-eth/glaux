# SPDX-License-Identifier: MIT
"""Verify output permissions and rejection of literal remote endpoints."""

import stat

import pytest

from scripts.tools import package_recovery_web as tool
from scripts.tools.test_package_recovery_web import _write_tree


@pytest.mark.parametrize("replacing", [False, True], ids=["new", "replacement"])
def test_bundle_outputs_are_world_readable(tmp_path, replacing):
    root = tmp_path / "source"
    _write_tree(root)
    out = tmp_path / "bundle"
    outputs = [out / tool.ARCHIVE_NAME, out / tool.MANIFEST_NAME]
    if replacing:
        out.mkdir()
        for path in outputs:
            path.write_bytes(b"old")
            path.chmod(0o600)

    tool.build(root, out, "v1.2.3")
    assert sorted(out.iterdir()) == sorted(outputs)
    for path in outputs:
        assert stat.S_IMODE(path.stat().st_mode) == 0o644


@pytest.mark.parametrize(
    "source",
    [
        pytest.param('new WebSocket("wss://remote.example/socket");', id="websocket"),
        pytest.param("new EventSource(`//remote.example/events`);", id="eventsource"),
        pytest.param('navigator.sendBeacon("https://remote.example/log", data);', id="navigator-sendbeacon"),
        pytest.param('sendBeacon("https://remote.example/log");', id="sendbeacon"),
        pytest.param('new XMLHttpRequest().open("GET", "https://remote.example/data");', id="xhr-open"),
        pytest.param(
            'xhr.open(selectMethod("GET", "POST"), /* endpoint */ "//remote.example/data", true);',
            id="xhr-open-method-expression",
        ),
    ],
)
def test_bundle_rejects_literal_external_endpoints(tmp_path, source):
    app = _write_tree(tmp_path)
    (app / "app.mjs").write_text(source, encoding="utf-8")
    out = tmp_path / "bundle"
    with pytest.raises(tool.InputError, match=r"EXTERNAL_URL: 'app\.mjs' loads"):
        tool.build(tmp_path, out, "v1.2.3")
    assert not out.exists()
