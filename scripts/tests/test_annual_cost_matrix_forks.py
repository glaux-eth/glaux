"""CLI coverage for Osaka baseline pricing and Glamsterdam sensitivity."""

import json

import pytest

from scripts.tools import annual_cost_matrix as annual
from scripts.tools.test_annual_cost_matrix import _all_rows


@pytest.fixture
def render_matrix(tmp_path):
    rows = [{**row, "execution_fork": "osaka"} for row in _all_rows()]
    source = tmp_path / "rows.json"
    source.write_text(json.dumps(rows), encoding="utf-8")
    report = tmp_path / "report.json"
    markdown = tmp_path / "report.md"

    def render(*fork_args):
        annual.main(["--input", str(source), "--json-out", str(report), "--markdown-out", str(markdown), *fork_args])
        return report.read_bytes(), markdown.read_bytes()

    return render


def test_osaka_matches_default(render_matrix):
    report, markdown = render_matrix("--fork", "osaka")
    assert (report, markdown) == render_matrix()
    baseline = json.loads(report)
    # The Osaka report keeps its shape: no fork key, no relabeling, untouched rows, no sensitivity note.
    assert list(baseline) == ["provenance", "transaction-rows", "operations", "fee-model", "operation-costs", "annual"]
    assert baseline["provenance"] == annual.PROVENANCE
    assert baseline["transaction-rows"] == [{**row, "execution_fork": "osaka"} for row in _all_rows()]
    assert b"Glamsterdam" not in markdown
    rows = {row["scenario"]: row for row in baseline["transaction-rows"]}
    assert rows["eoa.key_rotation.1"]["eip7623_total_gas"] == 21_000
    assert rows["eoa.eth_transfer.0"]["eip7623_total_gas"] == 21_000


def test_glamsterdam_reprices_only_the_fresh_eoa_sweep(render_matrix):
    osaka = json.loads(render_matrix("--fork", "osaka")[0])
    report, markdown = render_matrix("--fork", "glamsterdam")
    glamsterdam = json.loads(report)
    rows = {row["scenario"]: row for row in glamsterdam["transaction-rows"]}
    assert rows["eoa.key_rotation.1"]["eip7623_total_gas"] == 204_600
    assert rows["eoa.eth_transfer.0"]["eip7623_total_gas"] == 21_000
    assert glamsterdam["transaction-rows"] == [
        {**row, "eip7623_total_gas": 204_600} if row["scenario"] == "eoa.key_rotation.1" else row
        for row in osaka["transaction-rows"]
    ]
    base_rotation = osaka["operations"]["eoa"]["key_rotation"]
    rotation = glamsterdam["operations"]["eoa"]["key_rotation"]
    assert rotation == {**base_rotation, "eip7623_total_gas": base_rotation["eip7623_total_gas"] + 183_600}
    base_year = osaka["annual"]["active"]["systems"]["eoa"]["usd_per_year"]["ethereum-l1"]["calm"]["usd"]
    glamsterdam_year = glamsterdam["annual"]["active"]["systems"]["eoa"]["usd_per_year"]["ethereum-l1"]["calm"]["usd"]
    assert glamsterdam_year - base_year == pytest.approx(2 * 183_600 * 5 * 3000 / 1e9)
    assert b"204,600 gas (+183,600 gas, 9.74x" in markdown
