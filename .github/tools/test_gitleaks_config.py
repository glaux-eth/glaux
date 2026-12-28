"""Exercise the repository's narrow Solidity constant exception with Gitleaks."""

import json
import os
import shutil
import subprocess
import tomllib
from pathlib import Path

import pytest

CONFIG = Path(__file__).resolve().parents[2] / ".gitleaks.toml"
FINDINGS_EXIT_CODE = 7


@pytest.fixture
def gitleaks() -> str:
    """Use the scanner on PATH or report that the fixture cannot be scanned."""
    executable = shutil.which("gitleaks")
    if executable is None:
        if os.environ.get("CI"):
            pytest.fail("gitleaks is not on PATH in CI")
        pytest.skip("gitleaks is not on PATH; Solidity fixture scan skipped")
    return executable


def scan_line(gitleaks: str, tmp_path: Path, line: str) -> tuple[int, list[str]]:
    """Scan a Solidity line and return the exit status and finding rule IDs."""
    sources = tmp_path / "src"
    sources.mkdir()
    (sources / "Probe.sol").write_text(f"{line}\n", encoding="utf-8")
    report = tmp_path / "report.json"
    result = subprocess.run(
        [
            gitleaks,
            "dir",
            str(sources),
            "--config",
            str(CONFIG),
            "--gitleaks-ignore-path",
            str(tmp_path),
            "--redact=100",
            "--no-banner",
            "--exit-code",
            str(FINDINGS_EXIT_CODE),
            "--report-format",
            "json",
            "--report-path",
            str(report),
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert result.returncode in (0, FINDINGS_EXIT_CODE), result.stderr
    findings = json.loads(report.read_text(encoding="utf-8")) or []
    return result.returncode, [finding["RuleID"] for finding in findings]


def scan_fixture(gitleaks: str, tmp_path: Path, constant: str) -> tuple[int, list[str]]:
    """Scan the repository's Solidity probe expression with the given constant token."""
    return scan_line(
        gitleaks,
        tmp_path,
        f"            if (key.kind >= {constant} && GlauxCodec.b20(key.data.offset, limit) == address(0)) {{",
    )


def test_allowlist_scopes_exact_regex_and_target_rule() -> None:
    config = tomllib.loads(CONFIG.read_text(encoding="utf-8"))
    assert config.get("extend") == {"useDefault": True}
    regex_allowlists = [entry for entry in config.get("allowlists", []) if "regexes" in entry]
    assert len(regex_allowlists) == 1
    entry = regex_allowlists[0]
    assert entry.get("targetRules") == ["generic-api-key"]
    assert entry.get("regexTarget") == "secret"
    assert entry.get("regexes") == [
        r"^G\.KIND_SECP256K1_RAW$",
        r"^G\.KIND_SECP256K1_EIP712$",
        r"^KIND_SECP256K1_RAW$",
        r"^KIND_SECP256K1_EIP712$",
        r"^erc4337_empty_recipient$",
        r"^defaults\.key[12]$",
        r"^OTHER_P256_KEY$",
        r"^0x22ae6da6b482f9b1b19b0b897c3fd43884180a1c5ee361e1107a1bc635649dda$",
    ]
    assert set(entry) <= {"description", "targetRules", "regexTarget", "regexes"}


def assert_path_allowlist(allowlists: list[dict[str, object]]) -> None:
    """Require the two approved blocks and the exact generated-vector paths."""
    assert len(allowlists) == 2
    path_allowlists = [entry for entry in allowlists if "paths" in entry]
    assert len(path_allowlists) == 1
    entry = path_allowlists[0]
    assert entry["paths"] == [r"^test/vectors/.*\.json$", r"^test/birthpq-vectors/.*\.json$", r"^test/sequences/"]
    assert set(entry) <= {"description", "paths"}


def test_allowlist_scopes_exact_generated_vector_paths() -> None:
    config = tomllib.loads(CONFIG.read_text(encoding="utf-8"))
    assert_path_allowlist(config["allowlists"])


def test_rejects_an_extra_allowlisted_path() -> None:
    config = tomllib.loads(CONFIG.read_text(encoding="utf-8"))
    allowlists = config["allowlists"]
    entry = next(entry for entry in allowlists if "paths" in entry)
    entry["paths"].append(r"^src/")

    with pytest.raises(AssertionError, match=r"\^src/"):
        assert_path_allowlist(allowlists)


def test_ignores_only_the_exact_solidity_constant(gitleaks: str, tmp_path: Path) -> None:
    status, rules = scan_fixture(gitleaks, tmp_path, "G.KIND_SECP256K1_RAW")

    assert status == 0
    assert rules == []


@pytest.mark.parametrize(
    "constant",
    [
        "G.KIND_" + "SECP256K1_RAX",
        "XG.KIND_" + "SECP256K1_RAW",
        "G.KIND_" + "SECP256K1_RAWX",
        "GxKIND_" + "SECP256K1_RAW",
        "g.kind_" + "secp256k1_raw",
        "G.KIND_" + "SECP256K1_RAw",
    ],
)
def test_keeps_the_finding_for_nearby_values(gitleaks: str, tmp_path: Path, constant: str) -> None:
    status, rules = scan_fixture(gitleaks, tmp_path, constant)

    assert status == FINDINGS_EXIT_CODE
    assert rules == ["generic-api-key"]


def test_keeps_another_generic_secret_on_the_same_line(gitleaks: str, tmp_path: Path) -> None:
    synthetic_secret = "G.KIND_" + "SECP256K1_RAX"
    status, rules = scan_line(
        gitleaks,
        tmp_path,
        f'            if (key.kind >= G.KIND_SECP256K1_RAW && api_key == "{synthetic_secret}") {{',
    )

    assert status == FINDINGS_EXIT_CODE
    assert rules == ["generic-api-key"]


def test_keeps_a_different_rule_secret_on_the_same_line(gitleaks: str, tmp_path: Path) -> None:
    synthetic_pat = "ghp_" + "A1b2C3d4E5" * 3 + "f6G7h8"
    status, rules = scan_line(
        gitleaks,
        tmp_path,
        f'            if (key.kind >= G.KIND_SECP256K1_RAW && token == "{synthetic_pat}") {{',
    )

    assert status == FINDINGS_EXIT_CODE
    assert "github-pat" in rules
