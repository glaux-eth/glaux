"""Generate the three-chain PQ-AA study matrix from provenance-labelled JSON."""

import argparse
import html
import json
import re
from pathlib import Path
from typing import Any

from scripts.bundler import probe_bundler as probe
from scripts.tools import strict_json
from scripts.tools.rpc_url import redact_and_truncate

CHAINS = {
    "ethereum": ("Ethereum", "EIP-7623 calldata floor (included in transaction gas)"),
    "base": ("Base", "OP Stack L1 DA (transaction receipt l1Fee)"),
    "arbitrum": ("Arbitrum", "Arbitrum L1 DA (transaction gasUsedForL1 × effectiveGasPrice)"),
}
SCENARIOS = {
    "single-slh-verifier": (
        "Single GlauxSlhVerifier verification", "Native EOA verifier call",
        "Check the full ABI size. The reference verifier exceeds LIM-060 if used in validation.",
    ),
    "hybrid-birth": (
        "Hybrid birth with dormant PQ reserve", "GlauxEntry via native EOA required",
        "PQ possession verification exceeds LIM-060. Check complete UserOp size for each reserve shape.",
    ),
    "migra": (
        "MIGRA with 2-of-m SLH-DSA", "Native EOA delivery required for the full PQ payload",
        "Two proof entries total 15,778 B, already above MAX_USEROP_SIZE.",
    ),
    "pq-only-birth": (
        "Native n = 0 PQ-only birth", "GlauxEntry via native EOA required",
        "The native birth format and full PQ proofs require the native entry path.",
    ),
    "pq-spend-vs-session": (
        "Built-in pqSpend vs compact daily PQ session", "Native EOA for built-in pqSpend. Test the session separately.",
        "The built-in proof pair exceeds MAX_USEROP_SIZE. Compact session validation must still meet LIM-060.",
    ),
    "commercial-bundler-admission": (
        "Commercial ERC-4337 bundler admission", "Public mempool under test",
        "Check packed size, account and paymaster validation gas and the actual bundler verdict.",
    ),
}
SCENARIO_EVIDENCE = {
    "single-slh-verifier": (("native",), ("inclusion",)),
    "hybrid-birth": (("native",), ("inclusion",)),
    "migra": (("native",), ("inclusion",)),
    "pq-only-birth": (("native",), ("inclusion",)),
    "pq-spend-vs-session": (("native", "signed"), ("inclusion",)),
    "commercial-bundler-admission": (("signed",), ("admission", "inclusion")),
}
LIVE_STAGES = {
    "estimation": "simulation_verdict",
    "admission": "bundler_admission",
    "inclusion": "onchain_inclusion_gas",
}
PENDING = "pending-live-run"
RELEASES = {"v0.6.0-candidate": "v0.6.0", "historical-v0.4.0": "v0.4.0"}
# SemVer permits leading zeroes in build identifiers, but not in numeric prerelease identifiers.
_NUMBER = r"(?:0|[1-9][0-9]*)"
_PRERELEASE_ID = rf"(?:{_NUMBER}|[0-9]*[A-Za-z-][A-Za-z0-9-]*)"
_LOCAL_RELEASE = re.compile(
    rf"v{_NUMBER}\.{_NUMBER}\.{_NUMBER}"
    rf"(?:-{_PRERELEASE_ID}(?:\.{_PRERELEASE_ID})*)?"
    r"(?:\+[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*)?"
)
LOCAL_SIMULATION = "local-simulation"
LIVE = "live-probe"
LOCAL = "local-measured"
STRUCTURAL_NUMBERS = ("serialized_bytes", "verification_gas_limit", "paymaster_verification_gas_limit")
LOCAL_NUMBERS = ("calldata_bytes", "local_execution_gas", "local_verification_gas_used", "local_paymaster_gas_used")
LIVE_FIELDS = (
    "simulation_verdict", "bundler_admission", "rejection_reason", "onchain_inclusion_gas", "l1_data_fee_wei",
    "estimated_verification_gas_limit", "userop_hash", "transaction_hash", "block_number", "onchain_success",
    "receipt_error", "estimate_message", "submission_message", "entrypoint_error", "simulation_method",
    "native_estimate_gas",
)
INPUT_FIELDS = {
    "chain", "scenario", "provenance", "release", "source", "status", "reference",
    "provider", "rpc_url", "measurements", "probe",
}
VERDICTS = (None, "accepted", "rejected")


def _number(row: dict[str, Any], key: str) -> int | None:
    value = row.get(key)
    if value is not None and (type(value) is not int or value < 0):
        raise ValueError(f"{key} must be a non-negative integer or null")
    return value


def _text(value: Any, key: str, rpc_url: str) -> str | None:
    if value is None:
        return None
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"{key} must be a non-empty string or null")
    return redact_and_truncate(value.strip(), probe.MESSAGE_LIMIT, rpc_url)


def _structural(row: dict[str, Any]) -> dict[str, Any]:
    size, account, paymaster = (_number(row, key) for key in STRUCTURAL_NUMBERS)
    limits = [limit for limit in (account, paymaster) if limit is not None]
    return {
        "serialized_bytes": size,
        "verification_gas_limit": account,
        "paymaster_verification_gas_limit": paymaster,
        "exceeds_erc7562_size_limit": None if size is None else size > probe.MAX_USEROP_SIZE,
        "exceeds_lim060": None if not limits else max(limits) >= probe.MAX_VERIFICATION_GAS,
    }


def _labels(row: dict[str, Any], rpc_url: str) -> dict[str, Any]:
    return {key: _text(row.get(key), key, rpc_url) for key in ("profile", "phase")}


def _local_row(row: Any, rpc_url: str, pending: bool) -> dict[str, Any]:
    allowed = {*STRUCTURAL_NUMBERS, *LOCAL_NUMBERS, "local_simulation_verdict", "profile", "phase"}
    if not isinstance(row, dict) or not set(row) <= allowed:
        raise ValueError("measurement rows only accept structural and local fields")
    if pending and any(row.get(key) is not None for key in (*LOCAL_NUMBERS, "local_simulation_verdict")):
        raise ValueError("pending rows can only carry structural fields")
    verdict = row.get("local_simulation_verdict")
    if verdict not in VERDICTS:
        raise ValueError("invalid local simulation verdict")
    result = {key: _number(row, key) for key in LOCAL_NUMBERS}
    for limit, usage in (
        ("local_minimum_verification_gas", "local_verification_gas_used"),
        ("local_minimum_paymaster_verification_gas", "local_paymaster_gas_used"),
    ):
        gas = result[usage]
        result[limit] = None if gas is None else gas + probe.VALIDATION_GAS_SLACK
    return {**_structural(row), **result, **_labels(row, rpc_url), "local_simulation_verdict": verdict}


def _dry_rows(report: Any, rpc_url: str) -> list[dict[str, Any]]:
    if not isinstance(report, list) or not report:
        raise ValueError("a dry-run probe must contain a list of estimation payloads")
    rows = []
    for payload in report:
        params = payload.get("params") if isinstance(payload, dict) else None
        if (
            not isinstance(params, list) or len(params) != 2 or not isinstance(params[0], dict)
            or params[1] != probe.ENTRYPOINT_V07 or payload.get("method") != probe.ESTIMATE_METHOD
            or payload.get("measurement_origin", "dry-run") != "dry-run"
            or any(payload.get(key) is not None for key in LIVE_FIELDS)
        ):
            raise ValueError("invalid dry-run payload")
        rows.append({
            **probe.operation_metrics(params[0]), **_labels(payload, rpc_url), "measurement_origin": "dry-run",
        })
    return rows


def _submission_verdict(submission: Any) -> str | None:
    if submission is None:
        return None
    if not isinstance(submission, dict):
        raise ValueError("invalid submission outcome")
    category, code, rule = (submission.get(field) for field in ("category", "error_code", "rejection_rule"))
    if (
        category not in probe.BUNDLER_OUTCOME_CATEGORIES
        or (code is not None and type(code) is not int)
        or rule not in (None, "LIM-060", "MAX_USEROP_SIZE")
    ):
        raise ValueError("invalid submission outcome")
    return probe.bundler_verdict(probe.Outcome(category, error_code=code, rejection_rule=rule))


def _live_row(row: Any, rpc_url: str, chain: str, kind: str, chain_id: int, entrypoint: str) -> dict[str, Any]:
    if not isinstance(row, dict) or row.get("measurement_origin") != LIVE:
        raise ValueError("live observations require live-probe result rows")
    simulation, admission = row.get("simulation_verdict"), row.get("bundler_admission")
    outcome, submission = row.get("outcome"), row.get("submission_outcome")
    if (
        simulation not in VERDICTS or admission not in VERDICTS or not isinstance(outcome, dict)
        or (simulation is not None and (outcome.get("category") == probe.ACCEPTED) != (simulation == "accepted"))
        or admission != _submission_verdict(submission)
    ):
        raise ValueError("live verdicts require matching probe outcomes")
    userop_hash, tx_hash = row.get("userop_hash"), row.get("transaction_hash")
    method = row.get("simulation_method")
    expected_method = probe.NATIVE_ESTIMATE_METHOD if kind == "native" else probe.ESTIMATE_METHOD
    if method not in (None, expected_method) or (simulation is not None and method is None):
        raise ValueError("simulation verdict requires its RPC estimation method")
    if kind == "native" and (submission is not None or userop_hash is not None):
        raise ValueError("native probes cannot carry bundler admission or UserOperation hashes")
    native_estimate = _number(row, "native_estimate_gas")
    estimated_verification = _number(outcome, "verification_gas_limit")
    if (native_estimate is not None) != (kind == "native" and simulation == "accepted"):
        raise ValueError("native estimate gas requires a successful native estimate")
    if (estimated_verification is not None) != (kind == "signed" and simulation == "accepted"):
        raise ValueError("estimated verification gas requires a successful UserOperation estimate")
    if any(value is not None and not probe.is_hash(value) for value in (userop_hash, tx_hash)):
        raise ValueError("invalid probe evidence hash")
    if admission == "accepted" and userop_hash is None:
        raise ValueError("accepted admission requires the returned UserOperation hash")
    gas, fee = _number(row, "onchain_inclusion_gas"), _number(row, "l1_data_fee_wei")
    block, success = _number(row, "block_number"), row.get("onchain_success")
    if gas is not None and (
        tx_hash is None or block is None or type(success) is not bool or (kind == "signed" and userop_hash is None)
        or row.get("receipt_error") is not None or admission == "rejected"
    ):
        raise ValueError("inclusion gas requires receipt evidence")
    if gas is None and (block is not None or success is not None):
        raise ValueError("inclusion metadata requires receipt gas")
    if fee is not None and (gas is None or chain == "ethereum"):
        raise ValueError("a separate L1 data fee requires a rollup receipt")
    evidence = row.get("userop_evidence")
    structural = _structural(row)
    if kind == "signed" and gas is not None:
        measured = probe.verify_userop_inclusion(evidence, userop_hash, chain_id, entrypoint)
        if structural != measured:
            raise ValueError("reported UserOperation metrics do not match the measured operation bytes")
    elif evidence is not None:
        raise ValueError("UserOperation receipt evidence requires signed inclusion")
    reason = _text(row.get("rejection_reason"), "rejection_reason", rpc_url)
    if (reason is not None) != ("rejected" in (simulation, admission)):
        raise ValueError("each rejected observation requires a rejection reason")
    return {
        **structural, **_labels(row, rpc_url), "measurement_origin": LIVE, "operation_kind": kind,
        "simulation_verdict": simulation, "simulation_method": method,
        "bundler_admission": admission, "rejection_reason": reason,
        "estimate_message": _text(outcome.get("message") or None, "estimate message", rpc_url),
        "submission_message": _text(submission.get("message") or None, "submission message", rpc_url)
        if isinstance(submission, dict) else None,
        "receipt_error": _text(row.get("receipt_error"), "receipt error", rpc_url),
        "estimated_verification_gas_limit": estimated_verification, "native_estimate_gas": native_estimate,
        "onchain_inclusion_gas": gas, "l1_data_fee_wei": fee,
        "fee_scope": "transaction" if fee is not None else None,
        "inclusion_gas_scope": ("transaction" if kind == "native" else "user-operation") if gas is not None else None,
        "userop_hash": userop_hash, "transaction_hash": tx_hash, "block_number": block, "onchain_success": success,
    }


def _live_rows(
    report: Any, rpc_url: str, chain: str, scenario: str, provider: str | None,
) -> tuple[int, list[dict[str, Any]]]:
    if not isinstance(report, dict):
        raise ValueError("live inputs require a probe report")
    chain_id, kind = report.get("chain_id"), report.get("operation_kind")
    if type(chain_id) is not int or probe.CHAIN_IDS.get(chain_id) != chain or kind not in ("signed", "native"):
        raise ValueError("live inputs require a matching checked chain ID and signed or native evidence")
    if kind not in SCENARIO_EVIDENCE[scenario][0]:
        raise ValueError(f"{scenario} does not accept {kind} probe evidence")
    entrypoint = report.get("entrypoint")
    if kind == "signed" and (not isinstance(entrypoint, str) or entrypoint.lower() != probe.ENTRYPOINT_V07.lower()):
        raise ValueError("live bundler inputs require EntryPoint v0.7")
    if kind == "signed" and not provider:
        raise ValueError("live bundler inputs require a public provider label")
    results = report.get("results")
    if not isinstance(results, list):
        raise ValueError("live input has no probe results list")
    if results:
        return chain_id, [_live_row(row, rpc_url, chain, kind, chain_id, entrypoint) for row in results]
    error = _text(report.get("entrypoint_error") or None, "EntryPoint error", rpc_url)
    if report.get("entrypoint_supported") is not False or error is None:
        raise ValueError("empty probe results require an EntryPoint failure")
    return chain_id, [{"measurement_origin": LIVE, "entrypoint_error": error}]


def _observations(document: Any) -> tuple[str, str, list[dict[str, Any]]]:
    if not isinstance(document, dict) or not set(document) <= INPUT_FIELDS:
        raise ValueError("expected a matrix input object with declared provenance")
    chain, scenario, provenance = (document.get(key) for key in ("chain", "scenario", "provenance"))
    if not isinstance(chain, str) or chain not in CHAINS or not isinstance(scenario, str) or scenario not in SCENARIOS:
        raise ValueError("each input requires a recognized chain and scenario")
    if not isinstance(provenance, str) or provenance not in (*RELEASES, LOCAL_SIMULATION, PENDING):
        raise ValueError("each input requires explicit matrix provenance")
    release = document.get("release", RELEASES.get(provenance))
    if provenance == LOCAL_SIMULATION:
        if release is not None and (not isinstance(release, str) or not _LOCAL_RELEASE.fullmatch(release)):
            raise ValueError("local-simulation release must be a v-prefixed semantic version")
    elif release not in (*RELEASES.values(), None) or (provenance in RELEASES and RELEASES[provenance] != release):
        raise ValueError("release conflicts with matrix provenance")
    source, status = document.get("source"), document.get("status")
    if status != (PENDING if provenance == PENDING else None):
        raise ValueError("pending inputs require status pending-live-run")
    rpc_url = document.get("rpc_url", "")
    if not isinstance(rpc_url, str):
        raise ValueError("rpc_url must be a string")
    reference = _text(document.get("reference"), "reference", rpc_url)
    provider = _text(document.get("provider"), "provider", rpc_url)
    chain_id = None
    if source == LIVE and provenance in RELEASES and "measurements" not in document:
        chain_id, rows = _live_rows(document.get("probe"), rpc_url, chain, scenario, provider)
    elif source == LOCAL and provenance != PENDING:
        measurements = document.get("measurements")
        if not reference or "probe" in document or not isinstance(measurements, list) or not measurements:
            raise ValueError("local-measured inputs require a reference and measurement rows")
        rows = [_local_row(row, rpc_url, pending=False) for row in measurements]
    elif provenance == PENDING and source is None and "probe" in document and "measurements" not in document:
        rows = _dry_rows(document["probe"], rpc_url)
    elif provenance == PENDING and source is None and "probe" not in document:
        measurements = document.get("measurements", [{}])
        if not isinstance(measurements, list) or not measurements:
            raise ValueError("pending measurements must be a non-empty list")
        rows = [_local_row(row, rpc_url, pending=True) for row in measurements]
    else:
        raise ValueError("source is missing or incompatible with matrix provenance")
    common = {
        "provenance": provenance, "release": release, "source": source, "status": status,
        "provider": provider, "reference": reference, "chain_id": chain_id,
    }
    return chain, scenario, [{**dict.fromkeys(LIVE_FIELDS), **row, **common} for row in rows]


def build_matrix(documents: list[Any]) -> dict[str, Any]:
    """Build all 18 cells and preserve each observation's release and source."""
    observations = {(chain, scenario): [] for scenario in SCENARIOS for chain in CHAINS}
    for index, document in enumerate(documents, 1):
        try:
            chain, scenario, rows = _observations(document)
        except ValueError as exc:
            raise ValueError(f"input {index}: {exc}") from None
        observations[chain, scenario].extend(rows)
    cells = []
    for (chain, scenario), rows in observations.items():
        name, transport, structural = SCENARIOS[scenario]
        stages = {
            stage: sorted({row["provenance"] for row in rows if row[key] is not None})
            for stage, key in LIVE_STAGES.items()
        }
        qualifying = {provenance for stage in SCENARIO_EVIDENCE[scenario][1] for provenance in stages[stage]}
        cells.append({
            "chain": chain, "scenario": scenario, "name": name, "transport": transport,
            "structural_assessment": structural, "l1_data_component": CHAINS[chain][1],
            "status": "live-observed" if "v0.6.0-candidate" in qualifying else PENDING,
            "live_provenance": sorted({provenance for observed in stages.values() for provenance in observed}),
            "live_stages": stages,
            "observations": sorted(rows, key=lambda row: json.dumps(row, sort_keys=True)),
        })
    return {
        "schema_version": 1,
        "erc7562": {
            "max_userop_size_bytes": probe.MAX_USEROP_SIZE,
            "lim060_exclusive_max_verification_gas": probe.MAX_VERIFICATION_GAS,
            "lim030_validation_gas_slack": probe.VALIDATION_GAS_SLACK,
        },
        "cells": cells,
    }


METRICS = {
    "serialized_bytes": "Packed UserOp bytes",
    "exceeds_erc7562_size_limit": "Exceeds MAX_USEROP_SIZE",
    "verification_gas_limit": "Account verification gas limit",
    "paymaster_verification_gas_limit": "Paymaster verification gas limit",
    "exceeds_lim060": "Exceeds LIM-060",
    "calldata_bytes": "Local calldata bytes",
    "local_execution_gas": "Local execution gas",
    "local_verification_gas_used": "Local verification gas used",
    "local_paymaster_gas_used": "Local paymaster gas used",
    "local_minimum_verification_gas": "Local verification gas with LIM-030 slack",
    "local_minimum_paymaster_verification_gas": "Local paymaster gas with LIM-030 slack",
    "local_simulation_verdict": "Local simulation verdict",
    "simulation_verdict": "Simulation verdict (estimation)",
    "simulation_method": "Estimation RPC method",
    "native_estimate_gas": "Native transaction gas estimate",
    "estimated_verification_gas_limit": "Estimated verification gas limit",
    "bundler_admission": "Bundler admission (submission)",
    "rejection_reason": "Rejection reason",
    "estimate_message": "Estimation response",
    "submission_message": "Submission response",
    "entrypoint_error": "EntryPoint error",
    "receipt_error": "Receipt error",
    "onchain_inclusion_gas": "On-chain inclusion gas",
    "inclusion_gas_scope": "Inclusion gas scope",
    "onchain_success": "On-chain execution succeeded",
    "l1_data_fee_wei": "L1 data fee (wei)",
    "fee_scope": "L1 fee scope",
    "userop_hash": "UserOperation hash",
    "transaction_hash": "Transaction hash",
    "block_number": "Inclusion block",
}


def _table_row(values: tuple[Any, ...]) -> str:
    parts = []
    for value in values:
        display = "—" if value is None else str(value)
        parts.append(html.escape(" ".join(display.split())).replace("|", "&#124;").replace("`", "&#96;"))
    return "| " + " | ".join(parts) + " |"


def render_markdown(matrix: dict[str, Any]) -> str:
    """Render the study grid and show each recorded stage in its own row."""
    lines = [
        "# PQ-AA compatibility matrix",
        "",
        "ERC-7562 allows up to 8,192 B per packed ABI-encoded UserOperation. LIM-060 requires each verification "
        "gas limit to stay below 500,000. LIM-030 adds 4,000 gas to validation usage.",
        "",
        "| Scenario | Chain | Transport | Structural assessment | L1 data component | Candidate live coverage |",
        "| --- | --- | --- | --- | --- | --- |",
    ]
    for cell in matrix["cells"]:
        lines.append(_table_row((
            cell["name"], CHAINS[cell["chain"]][0], cell["transport"], cell["structural_assessment"],
            cell["l1_data_component"], cell["status"],
        )))
    for cell in matrix["cells"]:
        if not cell["observations"]:
            continue
        lines.extend(("", f"## {cell['name']} on {CHAINS[cell['chain']][0]}"))
        for row in cell["observations"]:
            lines.extend(("", "| Field | Value |", "| --- | --- |"))
            for key, label in {
                "provenance": "Provenance", "release": "Release", "source": "Source", "status": "Status",
                "provider": "Provider", "reference": "Reference", "profile": "Profile", "phase": "Phase",
                "chain_id": "Chain ID", **METRICS,
            }.items():
                if row.get(key) is not None or key in (
                    "simulation_verdict", "bundler_admission", "onchain_inclusion_gas", "l1_data_fee_wei",
                ):
                    lines.append(_table_row((label, row.get(key))))
    return "\n".join(lines) + "\n"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("inputs", nargs="*", type=Path, help="provenance-labelled input JSON files")
    parser.add_argument("--json-out", type=Path, required=True)
    parser.add_argument("--markdown-out", type=Path, required=True)
    args = parser.parse_args(argv)
    try:
        protected = {path.resolve() for path in args.inputs}
        targets = {args.json_out.resolve(), args.markdown_out.resolve()}
        if len(targets) != 2 or targets & protected:
            parser.error("output paths must be distinct from each other and the inputs")
    except (OSError, RuntimeError):
        parser.error("cannot resolve input or output paths")
    documents = []
    for index, path in enumerate(args.inputs, 1):
        try:
            documents.append(strict_json.loads(path.read_text(encoding="utf-8")))
        except (OSError, ValueError, RecursionError):
            parser.error(f"input {index} could not be read as strict JSON")
    try:
        matrix = build_matrix(documents)
    except ValueError as exc:
        parser.error(str(exc))
    try:
        args.json_out.write_text(json.dumps(matrix, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        args.markdown_out.write_text(render_markdown(matrix), encoding="utf-8")
    except OSError:
        parser.error("could not write matrix output")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
