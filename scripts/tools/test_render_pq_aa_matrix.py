"""Offline contract tests for the read-only PQ-AA matrix."""

import hashlib
import json
import os
from pathlib import Path

import pytest

from scripts.tools import render_pq_aa_matrix as matrix

ETH = 11155111
ARB = 421614
BASE = 84532
OP = 11155420
EP = "0x0000000071727de22e5e9d8baf0edac6f37da032"


def bundler(name="alpha", chain=ETH, gas=499_999):
    return {
        "name": name,
        "chain_id": chain,
        "ok": True,
        "entrypoint": EP,
        "error": None,
        "latency_ms": 1.125 if gas is not None else None,
        "gas_estimate": None
        if gas is None
        else {
            "preVerificationGas": 65_000,
            "verificationGasLimit": gas,
            "callGasLimit": 100_000,
        },
    }


def verifier(chain=ETH, mode="deployed", valid=True, wrapped=True):
    return {
        "mode": mode,
        "chain_id": chain,
        "validator_address": "0x" + "ab" * 20 if mode == "deployed" else None,
        "latency_ms": 0.0,
        "ok": valid is True,
        "valid": valid,
        "is_erc6492_wrapped": wrapped,
        "error": "eth_call: transport failure" if valid is None else None,
    }


def report(*items, call=None):
    return {
        "schema": "bundler-erc6492-probe/1",
        "bundlers": list(items),
        "erc6492": call,
        "ok": all(b["ok"] for b in items) and (call is None or call["ok"]),
    }


def save(path, doc):
    path.write_text(json.dumps(doc, indent=2), encoding="utf-8")
    return path


def run(inputs, output, markdown):
    return matrix.main([*map(str, inputs), "--json-out", str(output), "--md-out", str(markdown)])


def test_multi_chain_cli_and_canonical_digest(tmp_path):
    a = report(bundler("zeta"), bundler("alpha"), call=verifier())
    b = report(bundler("alpha", BASE, 500_000), call=verifier(BASE, "deployless", False))
    c = report(bundler("zeta", ARB, None))
    files = [save(tmp_path / str(i), doc) for i, doc in enumerate([a, b, c])]
    output, md = tmp_path / "out.json", tmp_path / "out.md"
    assert run(files, output, md) == 0
    raw, text = output.read_text(), md.read_text()
    result = json.loads(raw)
    assert raw == json.dumps(result, sort_keys=True, separators=(",", ":"), ensure_ascii=False) + "\n"
    a["bundlers"].reverse()
    encoded = sorted(json.dumps(r, sort_keys=True, separators=(",", ":")) for r in [a, b, c])
    digest = hashlib.sha256(("[" + ",".join(encoded) + "]").encode()).hexdigest()
    assert result["evidence_sha256"] == digest
    assert digest in text
    assert str(tmp_path) not in raw + text
    eth, arb, base, op = result["networks"]
    assert [row["chain_id"] for row in result["networks"]] == [ETH, ARB, BASE, OP]
    for name in ("Ethereum Sepolia", "Arbitrum Sepolia", "Base Sepolia", "OP Sepolia"):
        assert name in text
    for network in result["networks"]:
        assert [row["bundler_label"] for row in network["bundlers"]] == ["alpha", "zeta"]
    assert eth["bundlers"][0]["lim_060"] == "pass"
    assert eth["bundlers"][0]["gas_estimate"] == a["bundlers"][0]["gas_estimate"]
    assert eth["verifiers"][0]["erc6492"] == "valid"
    assert eth["verifiers"][0]["third_party"] == "untested"
    assert base["verifiers"][1]["erc6492"] == "invalid"
    assert base["bundlers"][0]["lim_060"] == "fail"
    assert arb["bundlers"][1]["entrypoint_v07"] == "supported"
    assert arb["bundlers"][1]["user_op_estimate"] == "untested"
    assert all(row["status"] == "untested" for row in op["bundlers"])
    assert "| OP Sepolia | 11155420 | alpha | untested |" in text
    assert "| Base Sepolia | 84532 | zeta | untested |" in text
    assert "| Base Sepolia | deployless | — | yes | invalid | invalid | untested |" in text
    assert "0x100" in text and "software fallback" in text
    assert "8,192 B" in text and "500,000" in text
    for scheme in ("STARK", "SLH-DSA"):
        assert f"| Ethereum Sepolia | alpha | {scheme} | untested | untested | untested |" in text
    files[0].write_text(json.dumps(a, sort_keys=True))
    assert run(files[::-1], output, md) == 0
    assert (output.read_text(), md.read_text()) == (raw, text)
    a["bundlers"][0]["latency_ms"] += 1
    assert matrix.build_matrix([a, b, c])["evidence_sha256"] != digest


def test_error_and_unwrapped_signature_are_distinct_from_rejection():
    item = bundler("alpha_beta")
    item.update(ok=False, gas_estimate=None, error="AA23 reverted | <redacted>\n![link](x) api_key=<redacted>")
    result = matrix.build_matrix(
        [
            report(item, call=verifier(wrapped=False)),
            report(call=verifier(mode="deployless", valid=None)),
        ]
    )
    text = matrix.render_markdown(result)
    assert "alpha&#95;beta" in text
    assert "AA23" not in text + json.dumps(result)
    eth = result["networks"][0]
    assert eth["bundlers"][0]["user_op_estimate"] == "error"
    assert eth["bundlers"][0]["lim_060"] == "untested"
    deployed, deployless = eth["verifiers"]
    assert deployed["verdict"] == "valid" and deployed["erc6492"] == "untested"
    assert deployless["verdict"] == "error"


def test_chainless_results_cannot_qualify_any_network():
    item = bundler(chain=None, gas=None)
    item.update(ok=False, entrypoint=None, error="eth_chainId: malformed JSON-RPC response")
    result = matrix.build_matrix([report(item, call=verifier(None))])
    assert result["probes_without_chain_id"] == 2
    for net in result["networks"]:
        assert net["bundlers"][0]["status"] == "untested"
        assert all(v["verdict"] == "untested" for v in net["verifiers"])


def test_verifier_only_and_no_guessed_bundler():
    result = matrix.build_matrix([report(call=verifier(OP))])
    assert result["networks"][-1]["verifiers"][0]["erc6492"] == "valid"
    assert "| OP Sepolia | 11155420 | untested | untested |" in matrix.render_markdown(result)


def test_shared_cli_options_constrain_evidence():
    with pytest.raises(matrix.InvalidReport, match="stages"):
        matrix.build_matrix([report(bundler(), bundler("other", gas=None))])
    with pytest.raises(matrix.InvalidReport, match="chain IDs"):
        matrix.build_matrix([report(bundler(), call=verifier(OP))])
    # A missing --chain-id permits endpoints on different networks.
    result = matrix.build_matrix([report(bundler(), bundler("other", OP), call=verifier(None))])
    assert result["probes_without_chain_id"] == 1
    assert result["networks"][-1]["bundlers"][1]["lim_060"] == "pass"


def test_failure_before_entrypoint_does_not_imply_estimation(tmp_path):
    failure = bundler("other", BASE, gas=None)
    failure.update(ok=False, entrypoint=None, error='chain ID mismatch "[[[[[[[" at <redacted>')
    source = save(tmp_path / "input", report(bundler(), failure, call=verifier()))
    result = matrix.build_matrix(matrix.read_reports([source]))
    row = result["networks"][2]["bundlers"][1]
    assert row["status"] == "error"
    assert row["user_op_estimate"] == row["lim_060"] == "untested"


def test_table_cells_escape_markup_and_line_breaks():
    row = matrix._row('<img src="x">|\n![x](y)\r\n`\\*~_&')
    assert row.count("|") == 2 and len(row.splitlines()) == 1
    for escape in ["&lt;", "&gt;", "&amp;", "&quot;", "&#124;", "&#91;", "&#96;", "&#92;", "&#42;", "&#95;"]:
        assert escape in row


@pytest.mark.parametrize("value,status", [(0, "pass"), (8192, "pass"), (8193, "fail"), (2**64 - 1, "fail")])
def test_signature_limit(value, status):
    assert matrix.assess_limits(None, value)["signature_size_check"] == status


@pytest.mark.parametrize("value,status", [(0, "pass"), (499_999, "pass"), (500_000, "fail"), (2**64 - 1, "fail")])
def test_paymaster_limit(value, status):
    item = bundler()
    item["gas_estimate"].update(paymasterVerificationGasLimit=value, paymasterPostOpGasLimit=2**64 - 1)
    result = matrix.build_matrix([report(item)])
    assert result["networks"][0]["bundlers"][0]["lim_060"] == status


@pytest.mark.parametrize("value", [True, False, -1, 2**64, 1.0, "0x42", [], {}])
def test_invalid_integer(value):
    with pytest.raises(ValueError):
        matrix.assess_limits(None, value)
    for field in matrix.REQUIRED_GAS | matrix.OPTIONAL_GAS:
        item = bundler()
        item["gas_estimate"][field] = value
        with pytest.raises(ValueError):
            matrix.build_matrix([report(item)])


@pytest.mark.parametrize("field", sorted(matrix.REQUIRED_GAS))
def test_producer_requires_positive_estimates(field):
    item = bundler()
    item["gas_estimate"][field] = 0
    with pytest.raises(ValueError):
        matrix.build_matrix([report(item)])
    del item["gas_estimate"][field]
    with pytest.raises(ValueError):
        matrix.build_matrix([report(item)])


@pytest.mark.parametrize(
    "raw",
    [
        b'{"ok":true,"ok":true}',
        b'{"a":{"ok":1,"\\u006fk":2}}',
        b"NaN",
        b"Infinity",
        b"-Infinity",
        b"\xef\xbb\xbf{}",
        b"\xff",
        pytest.param(b"[" * 5000 + b"]" * 5000, id="excessive-nesting"),
        b"{}{}",
        b"",
        b'{"bad":}',
    ],
)
def test_bad_json(tmp_path, raw):
    source = tmp_path / "report"
    source.write_bytes(raw)
    with pytest.raises(matrix.InvalidReport):
        matrix.read_reports([source])


@pytest.mark.parametrize("replacement", ["1e309", "NaN", "Infinity", "-Infinity", "[[[[[1]]]]]"])
def test_invalid_json_inside_valid_report(tmp_path, replacement):
    source = tmp_path / "probe"
    source.write_text(json.dumps(report(bundler())).replace("1.125", replacement))
    assert run([source], tmp_path / "out", tmp_path / "md") == 2
    assert list(tmp_path.iterdir()) == [source]


def test_bounded_reads(tmp_path, monkeypatch):
    path = save(tmp_path / "report", report(bundler()))
    size = path.stat().st_size
    monkeypatch.setattr(matrix, "MAX_REPORT_BYTES", size)
    assert matrix.read_reports([path]) == [report(bundler())]
    monkeypatch.setattr(matrix, "MAX_TOTAL_BYTES", 2 * size - 1)
    with pytest.raises(ValueError, match="size"):
        matrix.read_reports([path, path])
    path.write_bytes(path.read_bytes() + b" ")
    with pytest.raises(ValueError, match="size"):
        matrix.read_reports([path])


@pytest.mark.parametrize(
    "doc",
    [
        [],
        {},
        report(),
        report(bundler()) | {"schema": "bundler-erc6492-probe/2"},
        report(bundler()) | {"ok": 1},
        report(bundler()) | {"ok": False},
        report(bundler()) | {"extra": 0},
        report(bundler()) | {"bundlers": {}},
        report(bundler()) | {"erc6492": []},
        report(bundler()) | {"bundlers": [None]},
        report(bundler(), bundler()),
        report(bundler("ab|cd")),
        report(bundler("<redacted>")),
        report(bundler(chain=True)),
        report(bundler(chain=1)),
        report(bundler(chain=None)),
        report(bundler() | {"latency_ms": False}),
        report(bundler() | {"latency_ms": -1}),
        report(bundler() | {"ok": 1}),
        report(bundler() | {"latency_ms": None}),
        report(bundler() | {"entrypoint": None}),
        report(bundler() | {"entrypoint": "0x" + "00" * 20}),
        report(bundler() | {"error": "failed"}),
        report(bundler() | {"gas_estimate": None}),
        report(bundler() | {"signature_bytes": 100}),
        report(bundler() | {"probe_kind": "0x100"}),
        report(bundler() | {"tx_hash": None}),
        report(bundler() | {"user_op_hash": "0xab"}),
        report(call=verifier() | {"valid": 1}),
        report(call=verifier() | {"ok": False}),
        report(call=verifier() | {"mode": "unknown"}),
        report(call=verifier() | {"validator_address": None}),
        report(call=verifier() | {"mode": "deployless"}),
        report(call=verifier() | {"latency_ms": None}),
        report(call=verifier() | {"is_erc6492_wrapped": 0}),
        report(call=verifier() | {"valid": None}),
        report(call=verifier() | {"validator_address": "0x12"}),
        report(call=verifier() | {"error": "error"}),
    ],
)
def test_bad_provenance(doc):
    with pytest.raises(matrix.InvalidReport):
        matrix.build_matrix([doc])


def test_all_fields_required():
    doc = report(bundler(), call=verifier())
    for obj in [doc, doc["bundlers"][0], doc["erc6492"]]:
        for field in list(obj):
            old = obj.pop(field)
            with pytest.raises(matrix.InvalidReport):
                matrix.build_matrix([doc])
            obj[field] = old


@pytest.mark.parametrize(
    "first,second",
    [
        (report(bundler()), report(bundler(gas=None))),
        (report(call=verifier()), report(bundler(), call=verifier(valid=False))),
    ],
)
def test_duplicate_slots_across_files(tmp_path, first, second):
    files = [save(tmp_path / "a", first), save(tmp_path / "b", second)]
    with pytest.raises(ValueError, match="duplicate"):
        matrix.write_outputs(files, tmp_path / "out", tmp_path / "md")
    assert set(tmp_path.iterdir()) == set(files)


@pytest.mark.parametrize("field", ["tx_hash", "user_op_hash"])
@pytest.mark.parametrize("other_chain", [ETH, ARB])
def test_forged_hash_reuse(tmp_path, field, other_chain):
    first = report(bundler() | {field: "0x" + "ab" * 32})
    second = report(bundler("other", other_chain) | {field: "0x" + "AB" * 32})
    paths = [save(tmp_path / "one", first), save(tmp_path / "two", second)]
    with pytest.raises(ValueError, match="reused evidence hash"):
        matrix.write_outputs(paths, tmp_path / "out", tmp_path / "md")
    with pytest.raises(ValueError, match="read-only"):
        matrix.build_matrix([first])


@pytest.mark.parametrize(
    "leak",
    [
        "https://rpc.example/path",
        "http://host/?id=example",
        "hTTps://user:pass@host",
        "https://localhost",
        "HtTpS%3A%2F%2Fhost",
        "authorization: Bearer dummy",
        "API_KEY=example",
        "X-Api-Key: demo",
        "www.example.invalid",
        "Cookie: demo",
        "?project_id=example",
        "private_key=dummy",
        "token=example",
        "accessToken: sample",
        "password=example",
        "basic dXNlcjpwYXNz",
        "sk-" + "x" * 24,
        "0x" + "a" * 64,
        'bad "apiKey":"dummy"',
    ],
)
def test_leak_fails_closed_without_echo(tmp_path, capsys, leak):
    call = verifier(valid=None)
    call["error"] = "eth_call: JSON-RPC error: " + leak
    item = bundler() | {"ok": False, "error": leak, "gas_estimate": None}
    for doc in [report(call=call), report(item), report(bundler(leak)), report(bundler()) | {leak: 1}]:
        path = save(tmp_path / "report", doc)
        assert run([path], tmp_path / "out", tmp_path / "md") == 2
        captured = capsys.readouterr()
        assert captured.err and leak not in captured.err and not captured.out
        assert list(tmp_path.iterdir()) == [path]


@pytest.mark.parametrize("name", ["api_key-example", "token_dummy", "sk-" + "x" * 20, "a" * 64])
def test_credential_like_public_label(name):
    with pytest.raises(ValueError):
        matrix.build_matrix([report(bundler(name))])


@pytest.fixture
def paths(tmp_path):
    return save(tmp_path / "probe", report(bundler())), tmp_path / "matrix.json", tmp_path / "matrix.md"


@pytest.mark.parametrize("index", [0, 1, 2])
@pytest.mark.parametrize("dangling", [True, False])
def test_symlinks(paths, index, dangling):
    target = paths[index]
    real = target.with_suffix(".original")
    if target.exists():
        target.rename(real)
    if not dangling:
        real.write_bytes(b"untouched")
    else:
        real.unlink(missing_ok=True)
    target.symlink_to(real)
    assert run([paths[0]], *paths[1:]) == 2
    assert target.is_symlink()
    assert not real.exists() if dangling else real.read_bytes() == b"untouched"


def test_symlink_directory(paths, tmp_path):
    source, output, md = paths
    link = tmp_path / "link"
    link.symlink_to(tmp_path, target_is_directory=True)
    assert run([source], output, link / md.name) == 2
    assert not md.exists() and not output.exists()


@pytest.mark.parametrize("other", ["matrix.json", "MATRIX.JSON", "probe", "PROBE"])
def test_case_collisions_and_input_overwrite(paths, tmp_path, other):
    source, output, _ = paths
    original = source.read_bytes()
    assert run([source], output, tmp_path / other) == 2
    assert list(tmp_path.iterdir()) == [source] and source.read_bytes() == original


@pytest.mark.parametrize("alias_input", [True, False])
def test_hardlink_collision(paths, alias_input):
    source, output, md = paths
    output.write_bytes(b"old")
    md.hardlink_to(source if alias_input else output)
    assert run([source], output, md) == 2
    assert output.read_bytes() == b"old"
    assert md.samefile(source if alias_input else output)


@pytest.mark.parametrize("existing", [True, False])
@pytest.mark.parametrize("failure", [1, 2])
def test_replace_failure_rolls_back_both_outputs(paths, tmp_path, monkeypatch, existing, failure):
    source, output, md = paths
    if existing:
        output.write_bytes(b"original\x00")
        md.write_bytes(b"prior markdown")
    before = {p: p.read_bytes() for p in tmp_path.iterdir()}
    real_replace = os.replace
    calls = []

    def replace(src, dst):
        calls.append(dst)
        assert Path(src).parent == Path(dst).parent
        assert Path(src).is_file()
        if len(calls) == failure:
            raise OSError("forced install failure")
        real_replace(src, dst)

    monkeypatch.setattr(os, "replace", replace)
    assert run([source], output, md) == 2
    assert calls[:failure] == [output, md][:failure]
    assert {p: p.read_bytes() for p in tmp_path.iterdir()} == before


def test_second_stage_failure_precedes_replacement(paths, tmp_path, monkeypatch):
    source, output, md = paths
    output.write_text("untouched")
    monkeypatch.setattr(os, "replace", lambda *_: pytest.fail("replacement before both files were staged"))
    assert run([source], output, tmp_path / "missing" / md.name) == 2
    assert set(tmp_path.iterdir()) == {source, output}
    assert output.read_text() == "untouched"
