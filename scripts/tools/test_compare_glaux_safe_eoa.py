"""Tests for the offline Glaux, EOA and Safe receipt comparison."""

import hashlib
import json
import os
import subprocess
import sys
from itertools import count
from pathlib import Path

import pytest

from scripts.tools import compare_glaux_safe_eoa as comparator

ETHEREUM = 11155111
ARBITRUM = 421614
BASE = 84532
OP = 11155420
SCRIPT = Path(comparator.__file__).resolve()
TX_IDS = count(1)


def _receipt(wallet: str = "glaux", operation: str = "spend", **fields: object) -> dict[str, object]:
    return {
        "wallet": wallet,
        "operation": operation,
        "tx_hash": f"0x{next(TX_IDS):064x}",
        "block_number": 129,
        "gas_used": 21_000,
        "effective_gas_price_wei": 11,
        "calldata_bytes": 64,
        **fields,
    }


def _chain(
    chain_id: int, *receipts: dict[str, object], fork: str | None = None
) -> dict[str, object]:
    chain: dict[str, object] = {"chain_id": chain_id, "receipts": list(receipts)}
    if fork is not None:
        chain["execution_fork"] = fork
    return chain


def _bundle(*chains: dict[str, object]) -> dict[str, object]:
    return {"chains": list(chains)}


def _run(*args: object, cwd: Path) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, str(SCRIPT), *(str(arg) for arg in args)],
        cwd=cwd,
        capture_output=True,
        text=True,
        check=False,
    )


@pytest.fixture
def bundle_path(tmp_path: Path) -> Path:
    path = tmp_path / "receipts.json"
    path.write_text(json.dumps(_bundle(_chain(ETHEREUM, _receipt(), fork="osaka"))), encoding="utf-8")
    return path


def test_four_chain_report() -> None:
    operations = ("deploy", "spend", "key_rotation", "recovery_replace", "pq_migra")
    wallets = ("glaux", "eoa", "safe_2of3")

    def rows(**fields: object) -> list[dict[str, object]]:
        return [_receipt(wallet, operation, **fields) for operation in operations for wallet in wallets]

    ethereum = rows()
    report = comparator.compare(_bundle(
        _chain(ETHEREUM, *ethereum, fork="osaka"),
        _chain(ARBITRUM, *rows(l1_fee_wei=0), fork="osaka"),
        _chain(BASE, *rows(l1_fee_wei=32), fork="glamsterdam"),
        _chain(OP, *rows(l1_fee_wei=33)),
    ))

    assert report["glaux_version"] == "v0.6.0"
    assert [chain["chain_id"] for chain in report["chains"]] == [BASE, ARBITRUM, ETHEREUM, OP]
    assert [chain["execution_fork"] for chain in report["chains"]] == ["glamsterdam", "osaka", "osaka", None]
    for chain, l1_fee in zip(report["chains"], (32, 0, 0, 33), strict=True):
        assert [row["operation"] for row in chain["comparisons"]] == list(operations)
        assert len(chain["receipts"]) == 15
        assert all(row["l1_fee_wei"] == l1_fee for row in chain["receipts"])
        assert all(row["total_fee_wei"] == 231_000 + l1_fee for row in chain["receipts"])
        assert all(not row["l1_fee_assumed_zero"] for row in chain["receipts"])
    table = comparator.markdown(report)
    for name in ("Ethereum Sepolia", "Arbitrum Sepolia", "Base Sepolia", "OP Sepolia"):
        assert f"## {name} (" in table
    assert "Glamsterdam." in table
    assert "Osaka." in table
    assert "| Spend | 231,032 | 231,032 | 231,032 | 1/1 | 1/1 |" in table
    assert str(ethereum[0]["tx_hash"]) in table
    assert table.count("`gas_used` already includes L1 data gas") == 1
    assert "`l1_fee_wei = 0`" in table


def test_fees_preserve_integer_precision_and_can_exceed_uint64() -> None:
    maximum = 2**64 - 1
    report = comparator.compare(_bundle(_chain(BASE, _receipt(
        gas_used=maximum, effective_gas_price_wei=maximum, l1_fee_wei=maximum,
    ))))
    row = report["chains"][0]["receipts"][0]
    assert type(row["l2_exec_fee_wei"]) is int
    assert row["l2_exec_fee_wei"] == 340_282_366_920_938_463_426_481_119_284_349_108_225
    assert type(row["total_fee_wei"]) is int
    assert row["total_fee_wei"] == 340_282_366_920_938_463_444_927_863_358_058_659_840


def test_ratios_use_total_fee_within_each_network_and_operation() -> None:
    spend = [
        _receipt("glaux", gas_used=21_000, effective_gas_price_wei=11, l1_fee_wei=3),
        _receipt("eoa", gas_used=21_000, effective_gas_price_wei=7, l1_fee_wei=5),
        _receipt("safe_2of3", gas_used=42_000, effective_gas_price_wei=11, l1_fee_wei=6),
    ]
    other_operation = _receipt("eoa", "deploy", l1_fee_wei=1)
    other_chain = _receipt("glaux", l1_fee_wei=0)
    report = comparator.compare(_bundle(_chain(BASE, *spend, other_operation), _chain(ARBITRUM, other_chain)))
    deploy, spend_comparison = report["chains"][0]["comparisons"]
    assert deploy["glaux_over_eoa"] is None
    assert spend_comparison["glaux_over_eoa"] == {"numerator": 231_003, "denominator": 147_005}
    assert spend_comparison["glaux_over_safe_2of3"] == {"numerator": 1, "denominator": 2}
    assert report["chains"][1]["comparisons"][0]["glaux_over_eoa"] is None


def test_zero_baseline_and_zero_glaux_fee() -> None:
    report = comparator.compare(_bundle(_chain(
        ETHEREUM, _receipt("glaux", effective_gas_price_wei=0), _receipt("eoa", effective_gas_price_wei=0),
        _receipt("safe_2of3"),
    )))
    comparison = report["chains"][0]["comparisons"][0]
    assert comparison["glaux_over_eoa"] is None
    assert comparison["glaux_over_safe_2of3"] == {"numerator": 0, "denominator": 1}
    assert "| Spend | 0 | 0 | 231,000 | — | 0/1 |" in comparator.markdown(report)


@pytest.mark.parametrize("gas_used", [0, 20_999])
def test_gas_below_intrinsic_minimum_rejected(gas_used: int) -> None:
    with pytest.raises(ValueError, match="gas_used must be at least 21000"):
        comparator.compare(_bundle(_chain(ETHEREUM, _receipt(gas_used=gas_used))))


def test_minimum_gas_accepted() -> None:
    report = comparator.compare(_bundle(_chain(ETHEREUM, _receipt(gas_used=21_000))))
    assert report["chains"][0]["receipts"][0]["gas_used"] == 21_000


def test_glamsterdam_fresh_eoa_delta() -> None:
    bundle = _bundle(_chain(ETHEREUM, _receipt("eoa", "key_rotation"), fork="osaka"))
    measured = comparator.compare(bundle)
    modeled = comparator.compare(bundle, glamsterdam_fresh_eoa=True)
    assert "glamsterdam_fresh_eoa_rotation" not in measured
    assert modeled["glamsterdam_fresh_eoa_rotation"] == {
        "osaka_gas": 21_000, "glamsterdam_gas": 204_600, "delta_gas": 183_600,
    }
    assert modeled["chains"] == measured["chains"]
    assert modeled["bundle_sha256"] == measured["bundle_sha256"]
    assert "| Fresh-EOA rotation | 21,000 | 204,600 | +183,600 |" in comparator.markdown(modeled)


def test_digest_matches_canonical_bytes() -> None:
    canonical = (
        b'{"chains":[{"chain_id":11155111,"receipts":[{"block_number":129,"calldata_bytes":64,'
        b'"effective_gas_price_wei":11,"gas_used":21000,"l1_fee_wei":0,"operation":"spend","tx_hash":"0x'
        + b"ab" * 32 + b'","wallet":"glaux"}]}]}'
    )
    report = comparator.compare(_bundle(_chain(ETHEREUM, _receipt(tx_hash="0x" + "ab" * 32))))
    assert report["bundle_sha256"] == hashlib.sha256(canonical).hexdigest()


def test_normalized_hash_and_report_ignore_input_order_and_equivalent_l1_default() -> None:
    glaux = _receipt(tx_hash="0x" + "ab" * 32)
    eoa = _receipt("eoa")
    safe = _receipt("safe_2of3", l1_fee_wei=7)
    first = _bundle(_chain(ETHEREUM, glaux, eoa), _chain(OP, safe))
    explicit = dict(reversed(list(dict(glaux, tx_hash="0x" + "AB" * 32, l1_fee_wei=0).items())))
    second = _bundle(_chain(OP, safe), _chain(ETHEREUM, eoa, explicit))
    report = comparator.compare(first)
    assert comparator.compare(json.loads(json.dumps(second, indent=4))) == report
    changed = _bundle(_chain(ETHEREUM, dict(glaux, block_number=130), eoa), _chain(OP, safe))
    assert comparator.compare(changed)["bundle_sha256"] != report["bundle_sha256"]


def test_duplicate_entry_rejected_even_with_different_hash() -> None:
    rows = _receipt(), _receipt(tx_hash="0x" + "cd" * 32)
    with pytest.raises(ValueError, match="duplicate receipt"):
        comparator.compare(_bundle(_chain(ETHEREUM, *rows)))


@pytest.mark.parametrize(("wallet", "operation"), [("eoa", "spend"), ("glaux", "deploy")])
def test_duplicate_tx_hash_across_slots_ignores_case(wallet: str, operation: str) -> None:
    first = _receipt(tx_hash="0x" + "aB" * 32)
    second = _receipt(wallet, operation, tx_hash="0x" + "Ab" * 32)
    with pytest.raises(ValueError, match="duplicate tx_hash"):
        comparator.normalize_bundle(_bundle(_chain(ETHEREUM, first, second)))


def test_duplicate_tx_hash_across_chains_rejected() -> None:
    row = _receipt(l1_fee_wei=0)
    with pytest.raises(ValueError, match="duplicate tx_hash"):
        comparator.normalize_bundle(_bundle(_chain(ETHEREUM, row), _chain(ARBITRUM, row)))


def test_duplicate_chain_rejected_even_when_operations_differ() -> None:
    with pytest.raises(ValueError, match="duplicate chain_id"):
        comparator.compare(_bundle(_chain(ETHEREUM, _receipt()), _chain(ETHEREUM, _receipt(operation="deploy"))))


@pytest.mark.parametrize("tx_hash", [
    "0x" + "a" * 63,
    "0x" + "a" * 65,
    "0x" + "g" * 64,
    "0X" + "a" * 64,
    "0x" + "a" * 64 + "\n",
    "a" * 66,
    123,
])
def test_invalid_transaction_hash(tx_hash: object) -> None:
    with pytest.raises(ValueError, match="tx_hash"):
        comparator.compare(_bundle(_chain(ETHEREUM, _receipt(tx_hash=tx_hash))))


@pytest.mark.parametrize(
    "field", ["block_number", "gas_used", "effective_gas_price_wei", "calldata_bytes", "l1_fee_wei"]
)
@pytest.mark.parametrize("value", [-1, True, 1.0, 2**64, "1", None])
def test_invalid_integer_fields(field: str, value: object) -> None:
    fields = {"l1_fee_wei": 1, field: value}
    with pytest.raises(ValueError, match=field):
        comparator.compare(_bundle(_chain(BASE, _receipt(**fields))), allow_zero_l1_fee=True)


@pytest.mark.parametrize(
    ("field", "value"), [("wallet", "safe"), ("wallet", []), ("operation", "rotate"), ("operation", {})]
)
def test_unknown_wallet_or_operation(field: str, value: object) -> None:
    row = _receipt()
    row[field] = value
    with pytest.raises(ValueError, match=f"unknown {field}"):
        comparator.compare(_bundle(_chain(ETHEREUM, row)))


@pytest.mark.parametrize("chain_id", [1, True, -1, 2**64, 11155111.0, "11155111"])
def test_invalid_or_unsupported_chain_id(chain_id: object) -> None:
    with pytest.raises(ValueError, match="chain_id"):
        comparator.compare(_bundle({"chain_id": chain_id, "receipts": [_receipt()]}))


@pytest.mark.parametrize("bundle", [
    [],
    {},
    {"chains": [], "extra": False},
    _bundle(),
    _bundle(_chain(ETHEREUM)),
    _bundle({"chain_id": ETHEREUM, "receipts": {}}),
    _bundle(_chain(ETHEREUM, {"wallet": "eoa"})),
    _bundle(_chain(ETHEREUM, _receipt(extra=0))),
])
def test_invalid_bundle_shapes(bundle: object) -> None:
    with pytest.raises(ValueError, match="missing or unexpected fields|nonempty array"):
        comparator.compare(bundle)


def test_unknown_execution_fork_rejected() -> None:
    with pytest.raises(ValueError, match="execution_fork"):
        comparator.compare(_bundle(_chain(ETHEREUM, _receipt(), fork="unknown")))


def test_nonzero_ethereum_l1_fee_is_rejected() -> None:
    with pytest.raises(ValueError, match="l1_fee_wei must be zero on L1"):
        comparator.compare(_bundle(_chain(ETHEREUM, _receipt(l1_fee_wei=1))), allow_zero_l1_fee=True)


@pytest.mark.parametrize("allow_zero", [False, True])
def test_nonzero_arbitrum_l1_fee_is_rejected(allow_zero: bool) -> None:
    with pytest.raises(ValueError, match="l1_fee_wei must be zero on Arbitrum"):
        comparator.compare(_bundle(_chain(ARBITRUM, _receipt(l1_fee_wei=1))), allow_zero_l1_fee=allow_zero)


@pytest.mark.parametrize("chain_id", [ARBITRUM, BASE, OP])
def test_missing_l2_l1_fee_is_fail_closed(chain_id: int) -> None:
    with pytest.raises(ValueError, match="l1_fee_wei is required on L2"):
        comparator.compare(_bundle(_chain(chain_id, _receipt())))


def test_l2_fee_override_preserves_provenance_and_distinguishes_explicit_zero() -> None:
    row = _receipt()
    missing = comparator.compare(_bundle(_chain(OP, row)), allow_zero_l1_fee=True)
    explicit = comparator.compare(_bundle(_chain(OP, dict(row, l1_fee_wei=0))))
    missing_row = missing["chains"][0]["receipts"][0]
    explicit_row = explicit["chains"][0]["receipts"][0]
    assert missing_row["l1_fee_wei"] == explicit_row["l1_fee_wei"] == 0
    assert missing_row["total_fee_wei"] == explicit_row["total_fee_wei"]
    assert missing_row["l1_fee_assumed_zero"] is True
    assert explicit_row["l1_fee_assumed_zero"] is False
    assert missing["bundle_sha256"] != explicit["bundle_sha256"]
    assert "0 (assumed)" in comparator.markdown(missing)
    assert "0 (assumed)" not in comparator.markdown(explicit)


def test_markdown_cells_escape_delimiters_markup_and_line_breaks() -> None:
    row = comparator._table_row("a|b\\c\r\nnext", "<tag>& `x` *y* [_z_] ~w~", 9)
    assert row == (
        "| a&#124;b&#92;c next | &lt;tag&gt;&amp; &#96;x&#96; &#42;y&#42; "
        "&#91;&#95;z&#95;&#93; &#126;w&#126; | 9 |"
    )
    assert row.count("|") == 4
    assert "\n" not in row and "\r" not in row


def test_cli_default_markdown_stdout(bundle_path: Path, tmp_path: Path) -> None:
    result = _run("--input", bundle_path, cwd=tmp_path)
    assert result.returncode == 0
    assert result.stderr == ""
    assert result.stdout.startswith("# Live receipt costs")
    assert "L1 data gas" not in result.stdout
    assert result.stdout.endswith("\n")


@pytest.mark.parametrize(("version_args", "expected"), [
    ((), "v0.6.0"),
    (("--protocol-version", "v0.15.0"), "v0.15.0"),
])
def test_cli_labels_json_and_markdown_reports(
    bundle_path: Path, tmp_path: Path, version_args: tuple[str, ...], expected: str,
) -> None:
    json_out, md_out = tmp_path / "report.json", tmp_path / "report.md"
    args = ("--input", bundle_path, "--json-out", json_out, "--md-out", md_out, *version_args)
    result = _run(*args, cwd=tmp_path)
    assert (result.returncode, result.stdout, result.stderr) == (0, "", "")
    assert json.loads(json_out.read_bytes())["glaux_version"] == expected
    markdown = md_out.read_text(encoding="utf-8")
    assert markdown.splitlines()[0] == f"# Live receipt costs for Glaux {expected}, EOA and Safe 2-of-3"
    assert f"| Spend | Glaux {expected} |" in markdown
    assert _run(*args, "--check", cwd=tmp_path).returncode == 0


def test_cli_protocol_version_overrides_the_bundle(bundle_path: Path, tmp_path: Path) -> None:
    bundle = json.loads(bundle_path.read_bytes())
    bundle_path.write_text(json.dumps({**bundle, "protocol_version": "0.14.0"}), encoding="utf-8")
    for version_args, expected in (((), "v0.14.0"), (("--protocol-version", "0.15.0"), "v0.15.0")):
        result = _run("--input", bundle_path, *version_args, cwd=tmp_path)
        assert (result.returncode, result.stderr) == (0, "")
        assert result.stdout.splitlines()[0] == f"# Live receipt costs for Glaux {expected}, EOA and Safe 2-of-3"


def test_cli_rejects_repeated_protocol_version(bundle_path: Path, tmp_path: Path) -> None:
    output = tmp_path / "report.json"
    result = _run(
        "--input", bundle_path, "--json-out", output,
        "--protocol-version", "v0.15", "--protocol-version", "v0.15.0", cwd=tmp_path,
    )

    assert (result.returncode, result.stdout) == (2, "")
    assert "--protocol-version may be specified only once" in result.stderr
    assert not output.exists()


@pytest.mark.parametrize("version", [
    "",
    "v0.15",
    "v0.15.0.1",
    "v0.15.0-rc1",
    "V0.15.0",
    "vv0.15.0",
    " v0.15.0",
    "v0.15.0\n",
    "v0.15.0\n\n# Injected",
    "v0.15.0 | injected",
    "[v0.15.0](https://example.invalid)",
    "<b>v0.15.0</b>",
    'v0.15.0","chains":"',
    "v\u0660.15.0",
])
def test_malformed_protocol_version_rejected(version: str) -> None:
    bundle = _bundle(_chain(ETHEREUM, _receipt()))
    with pytest.raises(ValueError, match="bundle.protocol_version must use vMAJOR.MINOR.PATCH"):
        comparator.compare({**bundle, "protocol_version": version})
    with pytest.raises(ValueError, match="--protocol-version must use vMAJOR.MINOR.PATCH"):
        comparator.compare(bundle, protocol_version=version)


@pytest.mark.parametrize("version", [None, 15, 0.15, True, ["v0.15.0"], {"version": "v0.15.0"}])
def test_non_string_bundle_protocol_version_rejected(version: object) -> None:
    with pytest.raises(ValueError, match="bundle.protocol_version must use vMAJOR.MINOR.PATCH"):
        comparator.compare({**_bundle(_chain(ETHEREUM, _receipt())), "protocol_version": version})


@pytest.mark.parametrize("existing", [False, True])
def test_cli_writes_deterministic_reports_and_check_passes(bundle_path: Path, tmp_path: Path, existing: bool) -> None:
    json_out, md_out = tmp_path / "report.json", tmp_path / "report.md"
    if existing:
        json_out.write_bytes(b"old JSON")
        md_out.write_bytes(b"old Markdown")
    args = ("--input", bundle_path, "--json-out", json_out, "--md-out", md_out, "--glamsterdam-fresh-eoa")
    generated = _run(*args, cwd=tmp_path)
    assert (generated.returncode, generated.stdout, generated.stderr) == (0, "", "")
    assert set(tmp_path.iterdir()) == {bundle_path, json_out, md_out}
    json_bytes, md_bytes = json_out.read_bytes(), md_out.read_bytes()
    assert json_bytes.endswith(b"\n")
    assert b"+183,600" in md_bytes
    assert json.loads(json_bytes)["glamsterdam_fresh_eoa_rotation"]["delta_gas"] == 183_600
    bundle_path.write_text(json.dumps(json.loads(bundle_path.read_bytes()), indent=4), encoding="utf-8")
    checked = _run(*args, "--check", cwd=tmp_path)
    assert (checked.returncode, checked.stdout, checked.stderr) == (0, "", "")
    assert (json_out.read_bytes(), md_out.read_bytes()) == (json_bytes, md_bytes)


@pytest.mark.parametrize("format_flag", ["--json-out", "--md-out"])
def test_cli_check_detects_byte_drift_without_rewriting(
    format_flag: str, bundle_path: Path, tmp_path: Path
) -> None:
    report = tmp_path / "report"
    args = ("--input", bundle_path, format_flag, report)
    assert _run(*args, cwd=tmp_path).returncode == 0
    drift = report.read_bytes().replace(b"\n", b"\r\n")
    report.write_bytes(drift)
    result = _run(*args, "--check", cwd=tmp_path)
    assert result.returncode == 1
    assert "report differs" in result.stderr
    assert report.read_bytes() == drift


@pytest.mark.parametrize(("contents", "message"), [
    ('{"chains":[],"chains":[]}', "duplicate key"),
    ('{"chains":[{"chain_id":11155111,"receipts":[{"gas_used":1,"gas_used":2}]}]}', "duplicate key"),
    ('{"chains":[{"chain_id":NaN}]}', "invalid constant"),
    ('{"chains":[', "Expecting value"),
])
def test_cli_invalid_json_exits_two_without_output(tmp_path: Path, contents: str, message: str) -> None:
    bundle_path = tmp_path / "bundle.json"
    bundle_path.write_text(contents, encoding="utf-8")
    output = tmp_path / "report.json"
    result = _run("--input", bundle_path, "--json-out", output, cwd=tmp_path)
    assert result.returncode == 2
    assert message in result.stderr
    assert "Traceback" not in result.stderr
    assert not output.exists()


def test_cli_bounds_duplicate_key_error(bundle_path: Path, tmp_path: Path) -> None:
    key = "x" * 100_000
    bundle_path.write_text(f'{{"{key}": 1, "{key}": 2}}', encoding="utf-8")
    result = _run("--input", bundle_path, cwd=tmp_path)
    assert result.returncode == 2
    assert "duplicate key" in result.stderr
    assert "x" * 80 + "..." in result.stderr
    assert len(result.stderr) < 1024


def test_cli_check_requires_report_path(bundle_path: Path, tmp_path: Path) -> None:
    result = _run("--input", bundle_path, "--check", cwd=tmp_path)
    assert result.returncode == 2
    assert "--check requires" in result.stderr


def test_cli_check_requires_existing_report(bundle_path: Path, tmp_path: Path) -> None:
    output = tmp_path / "missing.md"
    result = _run("--input", bundle_path, "--check", "--md-out", output, cwd=tmp_path)
    assert result.returncode == 2
    assert "missing.md" in result.stderr
    assert not output.exists()


@pytest.mark.parametrize("target_name", ["receipts.json", "other", "missing"])
def test_cli_rejects_symlink_output(bundle_path: Path, tmp_path: Path, target_name: str) -> None:
    target = tmp_path / target_name
    if target_name == "other":
        target.write_bytes(b"untouched")
    original = target.read_bytes() if target.exists() else None
    alias = tmp_path / "alias"
    alias.symlink_to(target)
    result = _run("--input", bundle_path, "--json-out", alias, cwd=tmp_path)
    assert result.returncode == 2
    assert "symlink" in result.stderr
    assert alias.is_symlink()
    assert (target.read_bytes() if target.exists() else None) == original


@pytest.mark.parametrize("alias_target", ["input", "json_out"])
def test_cli_rejects_hard_link_alias(alias_target: str, bundle_path: Path, tmp_path: Path) -> None:
    json_out, md_out = tmp_path / "report.json", tmp_path / "report.md"
    if alias_target == "json_out":
        json_out.write_bytes(b"existing report")
    target = bundle_path if alias_target == "input" else json_out
    original = target.read_bytes()
    md_out.hardlink_to(target)

    result = _run("--input", bundle_path, "--json-out", json_out, "--md-out", md_out, cwd=tmp_path)

    assert result.returncode == 2
    assert "paths must be distinct" in result.stderr
    assert target.read_bytes() == md_out.read_bytes() == original
    if alias_target == "input":
        assert not json_out.exists()


def test_cli_rejects_case_variant_alias(bundle_path: Path, tmp_path: Path) -> None:
    alias = bundle_path.with_name(bundle_path.name.upper())
    if not alias.exists():
        pytest.skip("requires a case-insensitive filesystem")
    original = bundle_path.read_bytes()
    json_out = tmp_path / "report.json"

    result = _run("--input", bundle_path, "--json-out", json_out, "--md-out", alias, cwd=tmp_path)

    assert result.returncode == 2
    assert "paths must be distinct" in result.stderr
    assert bundle_path.read_bytes() == original
    assert not json_out.exists()


def test_cli_rejects_identical_output_paths(bundle_path: Path, tmp_path: Path) -> None:
    output = tmp_path / "report"

    result = _run("--input", bundle_path, "--json-out", output, "--md-out", output, cwd=tmp_path)

    assert result.returncode == 2
    assert "paths must be distinct" in result.stderr
    assert not output.exists()


@pytest.mark.parametrize(("first", "second"), [("report.json", "REPORT.JSON"), ("café", "cafe\u0301")])
def test_cli_new_output_names_follow_filesystem_alias_rules(
    bundle_path: Path, tmp_path: Path, first: str, second: str
) -> None:
    json_out, md_out = tmp_path / first, tmp_path / second
    json_out.touch()
    aliases = md_out.exists()
    json_out.unlink()

    result = _run("--input", bundle_path, "--json-out", json_out, "--md-out", md_out, cwd=tmp_path)

    if aliases:
        assert result.returncode == 2
        assert "paths must be distinct" in result.stderr
        assert list(tmp_path.iterdir()) == [bundle_path]
    else:
        assert result.returncode == 0
        assert json.loads(json_out.read_bytes())["chains"]
        assert md_out.read_bytes().startswith(b"# Live receipt costs")


@pytest.mark.parametrize("existing", [False, True])
@pytest.mark.parametrize("failure", ["directory", "missing_parent"])
def test_cli_invalid_second_path_preserves_first(
    bundle_path: Path, tmp_path: Path, existing: bool, failure: str
) -> None:
    json_out = tmp_path / "report.json"
    if existing:
        json_out.write_bytes(b"original")
    md_out = tmp_path if failure == "directory" else tmp_path / "missing" / "report.md"
    before = set(tmp_path.iterdir())
    result = _run("--input", bundle_path, "--json-out", json_out, "--md-out", md_out, cwd=tmp_path)
    assert result.returncode == 2
    assert "Traceback" not in result.stderr
    assert set(tmp_path.iterdir()) == before
    if existing:
        assert json_out.read_bytes() == b"original"


@pytest.mark.parametrize("json_exists", [False, True])
@pytest.mark.parametrize("md_exists", [False, True])
def test_cli_second_replace_failure_rolls_back_first(
    bundle_path: Path, tmp_path: Path, json_exists: bool, md_exists: bool,
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture,
) -> None:
    json_out, md_out = tmp_path / "report.json", tmp_path / "report.md"
    if json_exists:
        json_out.write_bytes(b"old JSON")
    if md_exists:
        md_out.write_bytes(b"old Markdown")
    before = set(tmp_path.iterdir())
    replace = os.replace

    def fail_markdown(source: Path, destination: Path) -> None:
        if destination == md_out:
            raise OSError("forced replacement failure")
        replace(source, destination)

    monkeypatch.setattr(os, "replace", fail_markdown)
    with pytest.raises(SystemExit) as exc:
        comparator.main(["--input", str(bundle_path), "--json-out", str(json_out), "--md-out", str(md_out)])
    assert exc.value.code == 2
    assert "forced replacement failure" in capsys.readouterr().err
    assert set(tmp_path.iterdir()) == before
    if json_exists:
        assert json_out.read_bytes() == b"old JSON"
    if md_exists:
        assert md_out.read_bytes() == b"old Markdown"


def test_cli_rejects_output_symlink_loop(bundle_path: Path, tmp_path: Path) -> None:
    json_out, loop = tmp_path / "report.json", tmp_path / "loop.md"
    loop.symlink_to(loop.name)

    result = _run("--input", bundle_path, "--json-out", json_out, "--md-out", loop, cwd=tmp_path)

    assert result.returncode == 2
    assert "loop.md" in result.stderr
    assert "Traceback" not in result.stderr
    assert not json_out.exists()


def test_cli_l2_fee_override(tmp_path: Path) -> None:
    bundle_path = tmp_path / "l2.json"
    bundle_path.write_text(json.dumps(_bundle(_chain(BASE, _receipt()))), encoding="utf-8")
    strict = _run("--input", bundle_path, cwd=tmp_path)
    assert strict.returncode == 2
    assert "--allow-zero-l1-fee" in strict.stderr
    allowed = _run("--input", bundle_path, "--allow-zero-l1-fee", cwd=tmp_path)
    assert allowed.returncode == 0
    assert "0 (assumed)" in allowed.stdout
