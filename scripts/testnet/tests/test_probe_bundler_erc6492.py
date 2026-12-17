"""Offline tests for the bundler and validator RPC probes."""

import json
import urllib.request
from io import BytesIO
from pathlib import Path
from typing import Any
from unittest.mock import Mock, call

import pytest
from eth_abi import decode, encode
from eth_utils import keccak

from scripts.testnet import probe_bundler_erc6492 as probe

BUNDLER_URL = "https://probe-user:probe-password@bundler.example/v1/bundler-path-secret?apikey=bundler-query-secret"
RPC_URL = "https://rpc.example/rpc/rpc-path-secret?token=rpc-query-secret"
INSECURE_URL = "http://localhost:8545/rpc"
ENTRYPOINT = "0x0000000071727De22E5E9d8BAf0edAc6f37da032"
SIGNER = "0x" + "12" * 20
VALIDATOR = "0x" + "ab" * 20
DIGEST = "0x" + "34" * 32
MAGIC = "6492" * 16
SIGNATURE = "0x" + encode(("address", "bytes", "bytes"), (SIGNER, b"\x01", b"\x02")).hex() + MAGIC
FIXTURE = {"signer": SIGNER, "digest": DIGEST, "signature": SIGNATURE}
USER_OP = {"sender": SIGNER, "nonce": "0x0", "callData": "0x"}
GAS = {"preVerificationGas": "0x5208", "verificationGasLimit": "0x3e8", "callGasLimit": "0xff"}
TRUE_WORD = "0x" + "00" * 31 + "01"
FALSE_WORD = "0x" + "00" * 32
# PUSH1 1, PUSH1 0, MSTORE8, PUSH1 1, PUSH1 0, RETURN: one raw byte, as the ERC-6492 reference constructor returns.
ONE_BYTE_INITCODE = "600160005360016000f3"


@pytest.fixture(autouse=True)
def forbid_http(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(urllib.request.OpenerDirector, "open", Mock(side_effect=AssertionError("unexpected HTTP")))


def _result(value: Any) -> dict[str, Any]:
    return {"jsonrpc": "2.0", "id": 1, "result": value}


def _error(code: int, message: str) -> dict[str, Any]:
    return {"jsonrpc": "2.0", "id": 1, "error": {"code": code, "message": message}}


def _bundler(*estimates: Any) -> Mock:
    return Mock(side_effect=[_result("0x2105"), _result([ENTRYPOINT]), *estimates])


def _call_fixture(signature: str = SIGNATURE) -> bytes:
    return encode(("address", "bytes32", "bytes"), (SIGNER, bytes.fromhex(DIGEST[2:]), bytes.fromhex(signature[2:])))


def _deployless_fixture() -> dict[str, str]:
    return {**FIXTURE, "deployless_calldata": "0x" + ONE_BYTE_INITCODE + _call_fixture().hex()}


def _hand_encoded(signature: bytes) -> str:
    """Lay out (address, bytes32, bytes) word by word, without eth_abi."""
    head = "00" * 12 + SIGNER[2:] + DIGEST[2:] + f"{0x60:064x}"
    return head + f"{len(signature):064x}" + signature.hex() + "00" * (-len(signature) % 32)


def _write_json(path: Path, value: Any) -> Path:
    path.write_text(json.dumps(value), encoding="utf-8")
    return path


def test_bundler_normalizes_hex_and_integer_gas() -> None:
    transport = _bundler(_result({**GAS, "paymasterVerificationGasLimit": 15, "paymasterPostOpGasLimit": "0x0"}))
    result = probe.probe_bundler(BUNDLER_URL, chain_id=8453, user_op=USER_OP, rpc_call=transport)

    assert result["ok"] is True
    assert result["chain_id"] == 8453
    assert result["entrypoint"] == ENTRYPOINT.lower()
    assert result["latency_ms"] >= 0
    assert result["error"] is None
    assert result["gas_estimate"] == {
        "preVerificationGas": 21000,
        "verificationGasLimit": 1000,
        "callGasLimit": 255,
        "paymasterVerificationGasLimit": 15,
        "paymasterPostOpGasLimit": 0,
    }
    assert transport.call_args_list == [
        call("eth_chainId", []),
        call("eth_supportedEntryPoints", []),
        call("eth_estimateUserOperationGas", [USER_OP, ENTRYPOINT.lower()]),
    ]


def test_http_transport_sends_only_read_only_rpc_methods(monkeypatch: pytest.MonkeyPatch) -> None:
    replies = [_result("0x2105"), _result([ENTRYPOINT]), _result(GAS), _result(TRUE_WORD)]
    opener = Mock(side_effect=[BytesIO(json.dumps(reply).encode()) for reply in replies])
    monkeypatch.setattr(urllib.request.OpenerDirector, "open", opener)

    assert probe.probe_bundler(BUNDLER_URL, user_op=USER_OP)["ok"] is True
    assert probe.probe_erc6492(RPC_URL, FIXTURE, validator_address=VALIDATOR)["ok"] is True
    requests = [item.args[0] for item in opener.call_args_list]
    assert all(request.get_method() == "POST" for request in requests)
    assert [json.loads(request.data)["method"] for request in requests] == [
        "eth_chainId",
        "eth_supportedEntryPoints",
        "eth_estimateUserOperationGas",
        "eth_call",
    ]


def test_bundler_chain_id_mismatch_stops_before_entrypoints() -> None:
    transport = _bundler()
    result = probe.probe_bundler(BUNDLER_URL, chain_id=1, user_op=USER_OP, rpc_call=transport)

    assert result["ok"] is False
    assert result["chain_id"] == 8453
    assert result["error"] == "chain ID mismatch: expected 1, found 8453"
    transport.assert_called_once_with("eth_chainId", [])


@pytest.mark.parametrize(
    "chain_id",
    [
        8453,
        "8453",
        "0xnothex",
        "0x0",
        True,
        None,
        pytest.param("0x1" + "0" * 64, id="uint256-overflow"),
        pytest.param("0x" + "f" * 5000, id="oversized"),
    ],
)
def test_bundler_rejects_malformed_or_zero_chain_id(chain_id: Any) -> None:
    transport = Mock(return_value=_result(chain_id))
    result = probe.probe_bundler(BUNDLER_URL, rpc_call=transport)

    assert result["ok"] is False
    assert result["chain_id"] is None
    json.dumps(result)
    transport.assert_called_once_with("eth_chainId", [])


def test_bundler_accepts_largest_uint256_chain_id() -> None:
    transport = Mock(side_effect=[_result("0x" + "f" * 64), _result([ENTRYPOINT])])
    result = probe.probe_bundler(BUNDLER_URL, rpc_call=transport)

    assert result["ok"] is True
    assert result["chain_id"] == 2**256 - 1
    assert json.loads(json.dumps(result))["chain_id"] == 2**256 - 1


@pytest.mark.parametrize("entrypoints", [[], [VALIDATOR], ENTRYPOINT])
def test_bundler_requires_v07_entrypoint(entrypoints: Any) -> None:
    transport = Mock(side_effect=[_result("0x1"), _result(entrypoints)])
    result = probe.probe_bundler(BUNDLER_URL, user_op=USER_OP, rpc_call=transport)

    assert result["ok"] is False
    assert result["entrypoint"] is None
    assert "eth_supportedEntryPoints" in result["error"]
    assert transport.call_count == 2


def test_bundler_redacts_json_rpc_rejection() -> None:
    transport = _bundler(_error(-32500, f"AA23 reverted at {BUNDLER_URL} with bundler-query-secret"))
    result = probe.probe_bundler(BUNDLER_URL, user_op=USER_OP, rpc_call=transport)

    assert result["ok"] is False
    assert result["gas_estimate"] is None
    assert result["latency_ms"] >= 0
    assert result["error"] == (
        "eth_estimateUserOperationGas: JSON-RPC error -32500: AA23 reverted at <redacted> with <redacted>"
    )


@pytest.mark.parametrize(
    "gas",
    [
        [],
        {**GAS, "verificationGasLimit": "0x0"},
        {**GAS, "verificationGasLimit": True},
        {**GAS, "verificationGasLimit": "0x1_0"},
        {**GAS, "verificationGasLimit": "1000"},
        {key: value for key, value in GAS.items() if key != "callGasLimit"},
        {**GAS, "paymasterPostOpGasLimit": -1},
        {**GAS, "paymasterVerificationGasLimit": None},
        {**GAS, "paymasterPostOpGasLimit": False},
        {**GAS, "callGasLimit": -1},
        {**GAS, "callGasLimit": 255.0},
        {**GAS, "callGasLimit": "0x"},
        {**GAS, "callGasLimit": "0xff\n"},
        {**GAS, "callGasLimit": "0x1" + "0" * 32},
        {**GAS, "verificationGasLimit": 2**128},
        {**GAS, "paymasterPostOpGasLimit": 2**128},
        {**GAS, "preVerificationGas": "0x1" + "0" * 64},
        {**GAS, "paymasterVerificationGasLimit": "0x" + "f" * 5000},
    ],
)
def test_bundler_fails_closed_on_invalid_gas(gas: Any) -> None:
    result = probe.probe_bundler(BUNDLER_URL, user_op=USER_OP, rpc_call=_bundler(_result(gas)))

    assert result["ok"] is False
    assert result["gas_estimate"] is None
    assert result["error"].startswith("gas estimate ")
    json.dumps(result)


def test_bundler_accepts_gas_at_entrypoint_field_widths() -> None:
    gas = {"preVerificationGas": "0x" + "f" * 64, "verificationGasLimit": "0x" + "f" * 32, "callGasLimit": 2**128 - 1}
    result = probe.probe_bundler(BUNDLER_URL, user_op=USER_OP, rpc_call=_bundler(_result(gas)))

    assert result["ok"] is True
    assert result["gas_estimate"] == {
        "preVerificationGas": 2**256 - 1,
        "verificationGasLimit": 2**128 - 1,
        "callGasLimit": 2**128 - 1,
    }
    assert json.loads(json.dumps(result))["gas_estimate"] == result["gas_estimate"]


@pytest.mark.parametrize("exception", [OSError, TimeoutError, OverflowError])
def test_bundler_redacts_transport_failure(exception: type[Exception]) -> None:
    transport = _bundler(exception(f"failed at {BUNDLER_URL} with probe-password and bundler-path-secret"))
    result = probe.probe_bundler(BUNDLER_URL, user_op=USER_OP, rpc_call=transport)

    assert result["ok"] is False
    assert result["latency_ms"] >= 0
    assert result["error"] == (
        "eth_estimateUserOperationGas: transport failure: failed at <redacted> with <redacted> and <redacted>"
    )


@pytest.mark.parametrize(
    "reply",
    [
        [],
        {"jsonrpc": "2.0", "id": 2, "result": GAS},
        {"jsonrpc": "2.0", "id": True, "result": GAS},
        {"jsonrpc": "2.0", "id": 1, "result": GAS, "error": {"code": -32500, "message": "AA23 reverted"}},
    ],
)
def test_bundler_rejects_malformed_json_rpc_reply(reply: Any) -> None:
    result = probe.probe_bundler(BUNDLER_URL, user_op=USER_OP, rpc_call=_bundler(reply))
    assert result["ok"] is False
    assert result["gas_estimate"] is None


def test_http_requires_explicit_opt_in() -> None:
    transport = _bundler()
    with pytest.raises(ValueError, match="plain http://"):
        probe.validate_rpc_url(INSECURE_URL)
    probe.validate_rpc_url(INSECURE_URL, allow_insecure_http=True)

    assert probe.probe_bundler(INSECURE_URL, rpc_call=transport)["ok"] is False
    transport.assert_not_called()
    result = probe.probe_bundler(INSECURE_URL, allow_insecure_http=True, rpc_call=transport)
    assert result["ok"] is True
    assert result["gas_estimate"] is None
    assert transport.call_args_list == [call("eth_chainId", []), call("eth_supportedEntryPoints", [])]


def test_erc6492_accepts_true_and_encodes_deployed_validator_call() -> None:
    transport = Mock(return_value=_result(TRUE_WORD))
    result = probe.probe_erc6492(RPC_URL, FIXTURE, validator_address=VALIDATOR, rpc_call=transport)

    assert result["ok"] is True
    assert result["valid"] is True
    assert result["is_erc6492_wrapped"] is True
    assert result["mode"] == "deployed"
    method, (tx, block) = transport.call_args.args
    assert (method, block, tx["to"]) == ("eth_call", "latest", VALIDATOR)
    selector = probe.UNIVERSAL_SIG_VALIDATOR_IS_VALID_SIG_SELECTOR
    assert selector == "0x98ef1ed8" == "0x" + keccak(text="isValidSig(address,bytes32,bytes)")[:4].hex()
    assert tx["data"].startswith(selector)
    args = decode(("address", "bytes32", "bytes"), bytes.fromhex(tx["data"][len(selector) :]))
    assert args == (SIGNER, bytes.fromhex(DIGEST[2:]), bytes.fromhex(SIGNATURE[2:]))


def test_erc6492_deployless_omits_recipient_and_pins_chain() -> None:
    fixture = _deployless_fixture()
    calldata = fixture["deployless_calldata"]
    transport = Mock(side_effect=[_result("0x1"), _result("0x01")])
    result = probe.probe_erc6492(RPC_URL, fixture, chain_id=1, rpc_call=transport)

    assert result["ok"] is True
    assert result["valid"] is True
    assert result["validator_address"] is None
    assert result["chain_id"] == 1
    assert result["mode"] == "deployless"
    assert transport.call_args_list == [call("eth_chainId", []), call("eth_call", [{"data": calldata}, "latest"])]


@pytest.mark.parametrize(("reply", "valid"), [("0x01", True), ("0x00", False)])
def test_erc6492_deployless_reads_reference_single_byte_verdict(reply: str, valid: bool) -> None:
    transport = Mock(return_value=_result(reply))
    result = probe.probe_erc6492(RPC_URL, _deployless_fixture(), rpc_call=transport)

    assert result["mode"] == "deployless"
    assert result["valid"] is valid
    assert result["ok"] is valid
    assert result["error"] is None
    transport.assert_called_once()


@pytest.mark.parametrize(
    "reply",
    [
        TRUE_WORD,
        FALSE_WORD,
        "0x02",
        "0xff",
        "0x",
        "0x1",
        "0x0",
        "0X01",
        "01",
        "0x01\n",
        "0x0001",
        "0x0100",
        "0x" + "00" * 32 + "01",
        1,
        0,
        True,
        False,
        None,
        ["0x01"],
        {"0x01": True},
    ],
)
def test_erc6492_deployless_rejects_anything_but_one_canonical_byte(reply: Any) -> None:
    result = probe.probe_erc6492(RPC_URL, _deployless_fixture(), rpc_call=Mock(return_value=_result(reply)))

    assert result["ok"] is False
    assert result["valid"] is None
    assert result["error"] == "eth_call must return a single 0x00 or 0x01 byte"


@pytest.mark.parametrize("size", [1, 31, 32, 33, 64, 65, 4096, 4097])
def test_erc6492_encodes_signature_bytes_in_both_modes(size: int) -> None:
    signature = bytes(index % 251 + 1 for index in range(size))
    encoded = _hand_encoded(signature)
    assert len(encoded) % 64 == 0
    fixture = {**FIXTURE, "signature": "0x" + signature.hex()}

    transport = Mock(return_value=_result(TRUE_WORD))
    deployed = probe.probe_erc6492(
        RPC_URL, fixture, validator_address=VALIDATOR, allow_deployed_sig=True, rpc_call=transport
    )
    assert deployed["valid"] is True
    transport.assert_called_once_with("eth_call", [{"to": VALIDATOR, "data": "0x98ef1ed8" + encoded}, "latest"])

    calldata = "0x" + ONE_BYTE_INITCODE + encoded
    transport = Mock(return_value=_result("0x01"))
    deployless = probe.probe_erc6492(
        RPC_URL, {**fixture, "deployless_calldata": calldata}, allow_deployed_sig=True, rpc_call=transport
    )
    assert deployless["valid"] is True
    transport.assert_called_once_with("eth_call", [{"data": calldata}, "latest"])


@pytest.mark.parametrize("signature", ["0x", "", "0x1", "0xzz", "1234", None, 5])
def test_erc6492_rejects_empty_or_malformed_signature(signature: Any) -> None:
    transport = Mock()
    result = probe.probe_erc6492(
        RPC_URL,
        {**FIXTURE, "signature": signature},
        validator_address=VALIDATOR,
        allow_deployed_sig=True,
        rpc_call=transport,
    )

    assert result["ok"] is False
    assert result["error"] == "signature must be non-empty 0x-prefixed hex bytes"
    transport.assert_not_called()


def test_erc6492_deployless_requires_fixture_arguments() -> None:
    calldata = "0x60006000f3" + _call_fixture("0x1234").hex()
    transport = Mock()
    result = probe.probe_erc6492(RPC_URL, {**FIXTURE, "deployless_calldata": calldata}, rpc_call=transport)

    assert result["ok"] is False
    assert "ABI-encoded fixture arguments" in result["error"]
    transport.assert_not_called()


def test_erc6492_reports_canonical_false_without_rpc_error() -> None:
    result = probe.probe_erc6492(
        RPC_URL, FIXTURE, validator_address=VALIDATOR, rpc_call=Mock(return_value=_result(FALSE_WORD))
    )
    assert result["ok"] is False
    assert result["valid"] is False
    assert result["error"] is None


@pytest.mark.parametrize(
    "reply",
    [
        "0x" + "00" * 31 + "02",
        "0x" + "00" * 31 + "ff",
        "0x01" + "00" * 31,
        "0x01",
        "0x00",
        TRUE_WORD + "00",
        "0x00" + TRUE_WORD[2:],
        "0X" + TRUE_WORD[2:],
        TRUE_WORD[2:],
        "0x",
        1,
        True,
        None,
        [TRUE_WORD],
    ],
)
def test_erc6492_rejects_noncanonical_bool(reply: Any) -> None:
    result = probe.probe_erc6492(
        RPC_URL, FIXTURE, validator_address=VALIDATOR, rpc_call=Mock(return_value=_result(reply))
    )
    assert result["ok"] is False
    assert result["valid"] is None
    assert result["error"] == "eth_call must return a canonical 32-byte ABI boolean"


def test_erc6492_requires_explicit_permission_for_unwrapped_signatures() -> None:
    fixture = {**FIXTURE, "signature": "0x1234"}
    transport = Mock(return_value=_result(TRUE_WORD))
    result = probe.probe_erc6492(RPC_URL, fixture, validator_address=VALIDATOR, rpc_call=transport)
    assert result["ok"] is False
    assert result["is_erc6492_wrapped"] is False
    assert "missing the ERC-6492 magic suffix" in result["error"]
    transport.assert_not_called()

    result = probe.probe_erc6492(
        RPC_URL, fixture, validator_address=VALIDATOR, allow_deployed_sig=True, rpc_call=transport
    )
    assert result["valid"] is True
    assert result["is_erc6492_wrapped"] is False
    transport.assert_called_once()


def test_erc6492_redacts_credential_echoes_in_rpc_errors() -> None:
    message = f"call failed for {RPC_URL} with rpc-path-secret and rpc-query-secret"
    transport = Mock(return_value=_error(-32000, message))
    result = probe.probe_erc6492(RPC_URL, FIXTURE, validator_address=VALIDATOR, rpc_call=transport)
    assert result["ok"] is False
    assert result["valid"] is None
    assert result["error"] == (
        "eth_call: JSON-RPC error -32000: call failed for <redacted> with <redacted> and <redacted>"
    )


def test_cli_writes_redacted_json_and_markdown(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    bundler = _bundler(_error(-32500, f"AA23 reverted | {BUNDLER_URL} with rpc-path-secret\nnext line"))
    verifier = Mock(side_effect=[_result("0x2105"), _result(TRUE_WORD)])
    transport_factory = Mock(side_effect=[bundler, verifier])
    monkeypatch.setattr(probe, "http_transport", transport_factory)
    op_path = _write_json(tmp_path / "operation.json", USER_OP)
    fixture_path = _write_json(tmp_path / "fixture.json", FIXTURE)
    json_path, md_path = tmp_path / "report.json", tmp_path / "report.md"

    assert (
        probe.main(
            [
                "--bundler",
                f"pimlico={BUNDLER_URL}",
                "--user-op",
                str(op_path),
                "--rpc",
                RPC_URL,
                "--erc6492-fixture",
                str(fixture_path),
                "--validator-address",
                VALIDATOR,
                "--chain-id",
                "0x2105",
                "--timeout",
                "3.5",
                "--json-out",
                str(json_path),
                "--md-out",
                str(md_path),
            ]
        )
        == 1
    )
    assert transport_factory.call_args_list == [
        call(BUNDLER_URL, timeout=3.5, allow_insecure_rpc=False),
        call(RPC_URL, timeout=3.5, allow_insecure_rpc=False),
    ]
    json_text = json_path.read_text(encoding="utf-8")
    markdown = md_path.read_text(encoding="utf-8")
    captured = capsys.readouterr()
    for text in (json_text, markdown, captured.out, captured.err):
        assert all(
            secret not in text
            for secret in (
                "probe-user",
                "probe-password",
                "bundler-path-secret",
                "bundler-query-secret",
                "rpc-path-secret",
            )
        )
        assert "https://" not in text
    assert not captured.out and not captured.err
    report = json.loads(json_text)
    assert set(report) == {"schema", "ok", "bundlers", "erc6492"}
    assert report["schema"] == "bundler-erc6492-probe/1"
    assert report["ok"] is False
    assert report["bundlers"][0]["error"].endswith("AA23 reverted | <redacted> with <redacted>\nnext line")
    assert report["erc6492"]["valid"] is True
    assert markdown.splitlines()[0] == (
        "| Probe | Target | Chain ID | Status | Latency (ms) | ERC-6492 wrapped "
        "| Signature valid | Gas estimate | Error |"
    )
    assert markdown.splitlines()[1] == "| --- | --- | --- | --- | --- | --- | --- | --- | --- |"
    assert len(markdown.splitlines()) == 4
    assert "AA23 reverted &#124; &lt;redacted&gt; with &lt;redacted&gt; next line" in markdown
    assert f"| ERC-6492 | {VALIDATOR} | 8453 | PASS |" in markdown


@pytest.mark.parametrize("candide_passes", [True, False])
def test_cli_exit_code_includes_each_bundler(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], candide_passes: bool
) -> None:
    candide = _bundler() if candide_passes else Mock(side_effect=[_result("0x2105"), _result([])])
    monkeypatch.setattr(probe, "http_transport", Mock(side_effect=[_bundler(), candide]))

    status = probe.main(["--bundler", f"pimlico={BUNDLER_URL}", "--bundler", "candide=https://candide.example/rpc"])

    assert status == (0 if candide_passes else 1)
    report = json.loads(capsys.readouterr().out)
    assert [(item["name"], item["ok"]) for item in report["bundlers"]] == [
        ("pimlico", True),
        ("candide", candide_passes),
    ]


def test_cli_uses_allow_deployed_sig_flag(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    transport = Mock(return_value=_result(TRUE_WORD))
    monkeypatch.setattr(probe, "http_transport", Mock(return_value=transport))
    fixture = _write_json(tmp_path / "fixture.json", {**FIXTURE, "signature": "0x1234"})
    assert (
        probe.main(
            [
                "--rpc",
                RPC_URL,
                "--erc6492-fixture",
                str(fixture),
                "--validator-address",
                VALIDATOR,
                "--allow-deployed-sig",
            ]
        )
        == 0
    )
    assert json.loads(capsys.readouterr().out)["erc6492"]["is_erc6492_wrapped"] is False


def test_cli_deployless_accepts_reference_return_format(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    transport = Mock(return_value=_result("0x01"))
    monkeypatch.setattr(probe, "http_transport", Mock(return_value=transport))
    fixture = _write_json(tmp_path / "fixture.json", _deployless_fixture())
    md_path = tmp_path / "report.md"

    assert probe.main(["--rpc", RPC_URL, "--erc6492-fixture", str(fixture), "--md-out", str(md_path)]) == 0
    verifier = json.loads(capsys.readouterr().out)["erc6492"]
    assert (verifier["mode"], verifier["valid"], verifier["validator_address"]) == ("deployless", True, None)
    assert "| ERC-6492 | deployless | — | PASS |" in md_path.read_text(encoding="utf-8")
    transport.assert_called_once()


def test_markdown_neutralizes_links_images_and_table_syntax() -> None:
    error = "boom ![x](//tracker.example/p) [a](b) <img src=x> `c` \\| d\r\ne f"
    item = {
        "name": "alto",
        "ok": False,
        "chain_id": None,
        "entrypoint": None,
        "gas_estimate": None,
        "latency_ms": None,
        "error": error,
    }
    markdown = probe.markdown_report({"schema": probe.SCHEMA, "ok": False, "bundlers": [item], "erc6492": None})

    lines = markdown.splitlines()
    assert len(lines) == 3
    assert lines[2].count("|") == 10
    assert all(char not in lines[2] for char in "[]`\\<>")
    assert lines[2].endswith(
        "| boom !&#91;x&#93;(//tracker.example/p) &#91;a&#93;(b) &lt;img src=x&gt; &#96;c&#96; &#92;&#124; d e f |"
    )


@pytest.mark.parametrize(
    "chain_id",
    [
        "0",
        "0x0",
        "0x",
        "1.5",
        "abc",
        pytest.param("9" * 100, id="decimal-above-uint256"),
        pytest.param("0x1" + "0" * 64, id="uint256-overflow"),
        pytest.param("9" * 5000, id="oversized-decimal"),
    ],
)
def test_cli_rejects_chain_id_outside_uint256(chain_id: str, capsys: pytest.CaptureFixture[str]) -> None:
    assert probe.main(["--bundler", "alto=https://bundler.example/rpc", "--chain-id", chain_id]) == 2
    captured = capsys.readouterr()
    assert captured.err == "--chain-id must be a positive uint256 integer\n"
    assert not captured.out


def test_cli_malformed_argument_does_not_echo_url(capsys: pytest.CaptureFixture[str]) -> None:
    with pytest.raises(SystemExit) as exc:
        probe.main([f"--allow-insecure-rpc={BUNDLER_URL}"])
    assert exc.value.code == 2
    assert "invalid argument or missing value" in capsys.readouterr().err
