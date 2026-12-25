"""ERC-4337 v0.7 bundler acceptance probe.

Asks a bundler whether it serves EntryPoint v0.7 and whether it accepts gas
estimation for the UserOperations of three signature profiles, both when the
account is created by the operation ("birth") and when it already exists
("post_birth"). Every answer is reduced to one category, so that bundlers can
be compared.

The built-in payloads are unsigned. Addresses, factory data and signatures are
fixed public placeholders of the right shape: no key material is read or
produced. A bundler cannot validate them, so the built-in profiles probe two
things only: that EntryPoint v0.7 is reachable on the wire, and how the
bundler's errors are classified. They do not exercise the account's signature
validation, and so say nothing about the P-256 precompile at `0x100` at run
time.

`--ops-json PATH` replaces the built-in profiles with real signed
UserOperations of a deployed or counterfactual account. Those reach the
account's validation, so they do test the runtime `0x100` P-256 path. The file
holds a list of entries, or an object `{"operations": [...]}`; each entry is
`{"profile": LABEL, "phase": LABEL, "operation": {...}}`, where the operation
is sent unchanged as the first parameter of `eth_estimateUserOperationGas`.
The probe signs nothing: the operations are signed elsewhere.

The RPC URL must be `https://`; plain `http://` (a local bundler, say) is
accepted only with `--allow-insecure-rpc`. The report never contains the RPC
URL, which may embed an API key: every message taken from the bundler or the
transport is scrubbed of any URL and of the endpoint's secret-bearing parts
(`scripts.tools.rpc_url.redact`) before it is truncated.

The exit status is 0 on success, 1 on rejection, unsupported EntryPoint v0.7
or a pending receipt lookup, 2 on usage or invalid input, and 3 on network,
transport, or RPC failure.

Usage::

    python -m scripts.bundler.probe_bundler --rpc-url URL [--ops-json PATH] [--json-out FILE] [--dry-run]
        [--allow-insecure-rpc]
"""

import argparse
import http.client
import json
import re
import sys
import urllib.error
import urllib.request
from dataclasses import asdict, dataclass, field, replace
from pathlib import Path
from typing import Any, Callable, Iterable, NamedTuple, Sequence

from eth_abi import decode, encode
from eth_abi.exceptions import DecodingError
from eth_utils import keccak

from scripts.tools.rpc_url import redact, redact_and_truncate, validate_rpc_url

ENTRYPOINT_V07 = "0x0000000071727De22E5E9d8BAf0edAc6f37da032"
PHASES = ("birth", "post_birth")
ENTRYPOINTS_METHOD = "eth_supportedEntryPoints"
ESTIMATE_METHOD = "eth_estimateUserOperationGas"
NATIVE_ESTIMATE_METHOD = "eth_estimateGas"
SEND_METHOD = "eth_sendUserOperation"
USEROP_RECEIPT_METHOD = "eth_getUserOperationReceipt"
TX_RECEIPT_METHOD = "eth_getTransactionReceipt"
TX_METHOD = "eth_getTransactionByHash"
CHAIN_ID_METHOD = "eth_chainId"
CHAIN_IDS = {
    1: "ethereum", 11155111: "ethereum",
    8453: "base", 84532: "base",
    42161: "arbitrum", 421614: "arbitrum",
}

ACCEPTED = "accepted"
PRECOMPILE_REJECTED = "precompile_0x100_rejected"
GAS_EXCEEDED = "verification_gas_exceeded"
USEROP_SIZE_EXCEEDED = "userop_size_exceeded"
SIGNATURE_ERROR = "signature_error"
AA_VALIDATION = "aa_validation_error"
RPC_OR_TRANSPORT = "rpc_or_transport_error"
BUNDLER_OUTCOME_CATEGORIES = (
    ACCEPTED, PRECOMPILE_REJECTED, GAS_EXCEEDED, USEROP_SIZE_EXCEEDED, SIGNATURE_ERROR, AA_VALIDATION, RPC_OR_TRANSPORT,
)

EXIT_OK = 0
EXIT_BUNDLER_REJECTED = 1
EXIT_USAGE_ERROR = 2
EXIT_RPC_ERROR = 3

_UNSUPPORTED_ENTRYPOINT_ERROR = "EntryPoint v0.7 is not served by this bundler"

OPCODE_VALIDATION_CODE = -32502  # ERC-4337 JSON-RPC: rejected by the ERC-7562 opcode validation
EXECUTION_REVERTED_CODE = -32521  # ERC-4337 JSON-RPC: reverted during the execution phase
BIRTH_EXTRA_VERIFICATION_GAS = 500_000
MAX_USEROP_SIZE = 8_192
MAX_VERIFICATION_GAS = 500_000
VALIDATION_GAS_SLACK = 4_000
MESSAGE_LIMIT = 300
HTTP_TIMEOUT_SECONDS = 20.0
MAX_RESPONSE_BYTES = 1_048_576

P256_PRECOMPILE = 0x100
_LOW_ADDRESS_BOUND = 0x10000  # precompiles live at low addresses; larger hex literals are accounts or data

_AA_CODE = re.compile(r"\bAA\d{2}\b")
#: EntryPoint codes that report a verification gas limit exceeded or out of gas (AA26, AA36, AA40, AA41, AA95).
_GAS_AA_CODES = frozenset({"AA26", "AA36", "AA40", "AA41", "AA95"})
#: EntryPoint codes that report a signature failure returned by the account (AA24) or the paymaster (AA34).
_SIGNATURE_AA_CODES = frozenset({"AA24", "AA34"})
_RULE_VIOLATION = re.compile(r"erc[-\s]?7562", re.IGNORECASE)
_P256_NAME = re.compile(r"rip[-\s]?7212|eip[-\s]?7951|p256[-_\s]?verify", re.IGNORECASE)
_P256_CURVE = re.compile(r"p-?256|secp256r1", re.IGNORECASE)
_P256_FULL_ADDRESS = re.compile(r"\b0x0{37}100\b", re.IGNORECASE)
_P256_SHORT_ADDRESS = re.compile(r"\b0x0*100\b", re.IGNORECASE)
_P256_CALL_TARGET = re.compile(r'"(?:to|target|address|callee)"\s*:\s*"0x0*100"', re.IGNORECASE)
_PRECOMPILE_CONTEXT = re.compile(r"precompile|opcode", re.IGNORECASE)
_HEX_LITERAL = re.compile(r"\b0x[0-9a-f]+\b", re.IGNORECASE)
# "OOG" and "out of gas" (including hyphen/underscore forms) count, except in the EntryPoint hints
# "AA13 initCode failed or OOG" and "reverted (or OOG)" (or "or out of gas"): those say the step failed, not OOG.
_OUT_OF_GAS = re.compile(r"(\bor\s+)?\b(?:out[\s_-]+of[\s_-]+gas|OOG)\b", re.IGNORECASE)
# The account's own verification gas: neither preVerificationGas nor paymasterVerificationGasLimit.
_ACCOUNT_GAS = r"(?<!pre)(?<!pre[-_\s])(?<!paymaster)(?<!paymaster[-_\s])verification[\s_]*gas(?:[\s_]*limit)?"
# The bundler's error text is remote input of up to MAX_RESPONSE_BYTES: every pattern below must match in linear time.
# "exceed" is therefore spelled out with its inflections and anchored at a word boundary, never as `exceed\w*`, whose
# unbounded tail would overlap the gaps that follow it and backtrack quadratically on a long run of word characters.
_EXCEED = r"\bexceed(?:s|ed|ing)?\b"
_VERIFICATION_GAS = re.compile(
    r"max(?:imum)?[\s_]*verification[\s_]*gas"
    rf"|(?:over|above|insufficient|{_EXCEED}|too\s+little|too\s+much)\s+(?:the\s+)?(?:max(?:imum)?[\s_]*)?{_ACCOUNT_GAS}"
    rf"|{_ACCOUNT_GAS}\s*(?:is\s+|was\s+)?(?:{_EXCEED}|too\s+(?:high|low|small|large|little|much))",
    re.IGNORECASE,
)
_USEROP_SIZE = re.compile(
    r"\b(?:MAX[ _-]USER[ _-]?OP[ _-]SIZE|LIM[ _-]?010)\b"
    r"|\buser[ _-]?op(?:eration)?\s+(?:(?:is|was)\s+)?too (?:large|big)\b"
    r"|\buser[ _-]?op(?:eration)?\s+(?:size|length)\b[^.\n]{0,40}(?:exceed|too (?:large|big))"
    rf"|\buser[ _-]?op(?:eration)?\s+{_EXCEED}\s+(?:the\s+)?(?:max(?:imum)?\s+)?(?:size|length)\b"
    rf"|(?:max(?:imum)?|{_EXCEED})[^.\n]{{0,40}}(?:size|length)[^.\n]{{0,25}}user[ _-]?op(?:eration)?\b",
    re.IGNORECASE,
)
_LIM_060 = re.compile(r"\bLIM[ _-]?060\b|\bMAX[ _-]VERIFICATION[ _-]GAS\b", re.IGNORECASE)
_HEX_BYTES = re.compile(r"0x(?:[A-Fa-f0-9]{2})*")
_ADDRESS = re.compile(r"0x[A-Fa-f0-9]{40}", re.IGNORECASE)
_HASH = re.compile(r"0x[A-Fa-f0-9]{64}")
_PACKED_USEROP_TYPES = ("address", "uint256", "bytes", "bytes", "bytes32", "uint256", "bytes32", "bytes", "bytes")
_PACKED_USEROP_ABI = "(" + ",".join(_PACKED_USEROP_TYPES) + ")"
_USEROP_HASH_TYPES = ("address", "uint256", "bytes32", "bytes32", "bytes32", "uint256", "bytes32", "bytes32")
_HANDLE_OPS_ABI = (_PACKED_USEROP_ABI + "[]", "address")
_HANDLE_AGGREGATED_OPS_ABI = (f"({_PACKED_USEROP_ABI}[],address,bytes)[]", "address")
_HANDLE_OPS = keccak(text=f"handleOps({','.join(_HANDLE_OPS_ABI)})")[:4]
_HANDLE_AGGREGATED_OPS = keccak(text=f"handleAggregatedOps({','.join(_HANDLE_AGGREGATED_OPS_ABI)})")[:4]

#: A transport sends one JSON-RPC call and returns the decoded response object.
Transport = Callable[[str, list[Any]], dict[str, Any]]
#: One estimation to request: the profile label, the phase label and the JSON-RPC UserOperation.
Operation = tuple[str, str, dict[str, Any]]
_OPERATION_ENTRY_KEYS = frozenset({"profile", "phase", "operation"})


class TransportError(Exception):
    """The bundler could not be reached, or did not answer with a JSON object."""


@dataclass(frozen=True)
class Profile:
    """Placeholder shape of one signature profile: public constants only."""

    sender: str
    dummy_signature: str
    verification_gas: int


PLACEHOLDER_FACTORY = "0x" + "fa" * 20
PROFILES: dict[str, Profile] = {
    "p256_precompile_0x100": Profile("0x" + "a1" * 20, "0x" + "01" * 64, 200_000),
    "p256_software_fallback": Profile("0x" + "a2" * 20, "0x" + "01" * 64, 900_000),
    "secp256k1_raw": Profile("0x" + "a3" * 20, "0x" + "01" * 64 + "1b", 150_000),
}


@dataclass(frozen=True)
class Outcome:
    """The category of one bundler answer, with the evidence it was derived from."""

    category: str
    aa_code: str | None = None
    error_code: int | None = None
    verification_gas_limit: int | None = None
    message: str = ""
    rejection_rule: str | None = None


@dataclass(frozen=True)
class ProfileResult:
    profile: str
    phase: str
    outcome: Outcome
    serialized_bytes: int | None = None
    exceeds_erc7562_size_limit: bool | None = None
    exceeds_lim060: bool | None = None
    simulation_verdict: str | None = None
    onchain_inclusion_gas: int | None = None
    l1_data_fee_wei: int | None = None
    measurement_origin: str = "live-probe"
    rejection_reason: str | None = None
    submission_outcome: Outcome | None = None
    userop_hash: str | None = None
    transaction_hash: str | None = None
    block_number: int | None = None
    onchain_success: bool | None = None
    receipt_error: str | None = None
    verification_gas_limit: int | None = None
    paymaster_verification_gas_limit: int | None = None
    simulation_method: str | None = None
    native_estimate_gas: int | None = None
    userop_evidence: dict[str, Any] | None = None

    @property
    def bundler_admission(self) -> str | None:
        return None if self.submission_outcome is None else bundler_verdict(self.submission_outcome)


@dataclass(frozen=True)
class ProbeReport:
    entrypoint_supported: bool
    supported_entrypoints: list[str]
    entrypoint_error: str = ""
    results: list[ProfileResult] = field(default_factory=list)
    entrypoint: str = ENTRYPOINT_V07
    chain_id: int | None = None
    operation_kind: str = "placeholder"
    _entrypoint_rpc_failed: bool = field(default=False, repr=False, compare=False)


def report_document(report: ProbeReport) -> dict[str, Any]:
    document = asdict(report)
    del document["_entrypoint_rpc_failed"]
    if report.chain_id is not None:
        for result, row in zip(report.results, document["results"]):
            row["bundler_admission"] = result.bundler_admission
    return document


def build_user_operation(profile: str, phase: str) -> dict[str, str]:
    """Return the unsigned v0.7 JSON-RPC UserOperation of one profile and phase."""
    if profile not in PROFILES:
        raise ValueError(f"unknown profile: {profile}")
    if phase not in PHASES:
        raise ValueError(f"unknown phase: {phase}")
    spec = PROFILES[profile]
    birth = phase == "birth"
    operation = {"sender": spec.sender, "nonce": "0x0" if birth else "0x1"}
    if birth:
        operation["factory"] = PLACEHOLDER_FACTORY
        operation["factoryData"] = "0x" + format(list(PROFILES).index(profile), "064x")
    verification_gas = spec.verification_gas + (BIRTH_EXTRA_VERIFICATION_GAS if birth else 0)
    # Zero fees: the estimation then needs no prefund, so no deposit or balance is involved.
    operation.update(
        callData="0x",
        callGasLimit=hex(100_000),
        verificationGasLimit=hex(verification_gas),
        preVerificationGas=hex(100_000),
        maxFeePerGas="0x0",
        maxPriorityFeePerGas="0x0",
        signature=spec.dummy_signature,
    )
    return operation


def _custom_operation(profile: Any, phase: Any, operation: Any, label: str) -> Operation:
    """Return one checked custom operation; raise ValueError that names `label` for any other shape."""
    if not isinstance(profile, str) or not profile:
        raise ValueError(f'{label}: "profile" must be a non-empty string')
    if not isinstance(phase, str):
        raise ValueError(f'{label}: "phase" must be a string')
    if not isinstance(operation, dict) or not operation or not all(isinstance(key, str) for key in operation):
        raise ValueError(f'{label}: "operation" must be a non-empty JSON object')
    return profile, phase, dict(operation)


def load_custom_operations(path: Path | str) -> list[tuple[str, str, dict[str, Any]]]:
    """Read signed UserOperations from a JSON file and return them as `(profile, phase, operation)` triples.

    The file holds a non-empty list of entries, or an object whose single key `"operations"` holds that list. Each
    entry is an object with exactly a non-empty string `"profile"`, a string `"phase"` and a non-empty object
    `"operation"`: the v0.7 JSON-RPC UserOperation, sent as it is. Any other shape, an empty path, a file that
    cannot be read and a file that is not JSON raise ValueError; the message never echoes the content of the file.
    """
    # An empty path would otherwise resolve to the current directory.
    if not str(path).strip():
        raise ValueError("the path of the operations file is empty")
    try:
        text = Path(path).read_text(encoding="utf-8")
    except (OSError, ValueError) as exc:
        raise ValueError(f"the operations file cannot be read ({type(exc).__name__})") from exc
    try:
        document = json.loads(text)
    except (ValueError, RecursionError) as exc:
        raise ValueError("the operations file is not JSON") from exc
    if isinstance(document, dict):
        if set(document) != {"operations"}:
            raise ValueError('the operations file must be a list or an object with the single key "operations"')
        document = document["operations"]
    if not isinstance(document, list) or not document:
        raise ValueError("the operations file must hold a non-empty list of operations")
    operations = []
    for index, entry in enumerate(document):
        label = f"operations[{index}]"
        if not isinstance(entry, dict) or set(entry) != _OPERATION_ENTRY_KEYS:
            raise ValueError(f'{label} must be an object with exactly "profile", "phase" and "operation"')
        operations.append(_custom_operation(entry["profile"], entry["phase"], entry["operation"], label))
    return operations


def _planned_operations(profiles: Iterable[str], custom_operations: Sequence[Operation] | None) -> list[Operation]:
    """Return the estimations to request, in order: the custom operations when given, else the built-in profiles."""
    if custom_operations is None:
        names = [profiles] if isinstance(profiles, str) else list(profiles)
        return [(name, phase, build_user_operation(name, phase)) for name in names for phase in PHASES]
    if isinstance(custom_operations, (str, bytes, dict)) or not custom_operations:
        raise ValueError("custom_operations must be a non-empty sequence of (profile, phase, operation)")
    planned = []
    for index, entry in enumerate(custom_operations):
        label = f"custom_operations[{index}]"
        if not isinstance(entry, (tuple, list)) or len(entry) != 3:
            raise ValueError(f"{label} must be a (profile, phase, operation) triple")
        planned.append(_custom_operation(entry[0], entry[1], entry[2], label))
    return planned


def _rejects_p256_precompile(text: str, rule_violation: bool) -> bool:
    """Tell whether an error text blames the P-256 precompile at 0x100.

    A bare `0x100` is also an ordinary quantity, so it counts only as the full
    20-byte address, as the target of a call, next to a precompile/opcode
    wording, or inside an ERC-7562 rule violation. A rule violation that only
    says "precompile" counts unless it names another precompile address.
    """
    if _P256_NAME.search(text) or _P256_FULL_ADDRESS.search(text):
        return True
    if _P256_SHORT_ADDRESS.search(text):
        context = rule_violation or _PRECOMPILE_CONTEXT.search(text) is not None
        return context or _P256_CALL_TARGET.search(text) is not None
    if not rule_violation:
        return False
    if _P256_CURVE.search(text):
        return True
    addresses = {int(literal, 16) for literal in _HEX_LITERAL.findall(text)} - {P256_PRECOMPILE}
    names_other_precompile = any(address < _LOW_ADDRESS_BOUND for address in addresses)
    return "precompile" in text.lower() and not names_other_precompile


def classify_bundler_error(error_obj: Any, *, rpc_url: str = "") -> Outcome:
    """Map a JSON-RPC error object (None for no error) to exactly one category.

    The precedence is fixed:

    1. an explicit UserOperation size rejection, then the 0x100 precompile;
    2. a gas code of the EntryPoint (`AA26`, `AA36`, `AA40`, `AA41`, `AA95`);
    3. a signature code of the EntryPoint (`AA24`, `AA34`): the account or paymaster returned validation data
       that failed the EntryPoint's signature or aggregator check;
    4. a message about the verification gas limit, "out of gas" / "out-of-gas" / "out_of_gas", or "OOG" (but not the
       EntryPoint hints "failed or OOG", "reverted (or OOG)", or "or out of gas"), unless the error code says that the
       execution phase reverted;
    5. any other AAxx code (including `AA23` with empty revert data `0x`, which can be a bare revert or OOG and is
       never classified as `AA24` / signature failure);
    6. everything else.

    An opcode-validation rejection counts as a precompile rejection only if it names the precompile. The category is
    derived from the redacted text before truncation. An AA code in the top-level message takes precedence over
    codes in the nested error data.
    """
    if error_obj is None:
        return Outcome(ACCEPTED)
    code, parts = None, [error_obj]
    if isinstance(error_obj, dict):
        code, parts = error_obj.get("code"), [error_obj.get("message"), error_obj.get("data")]
    code = code if type(code) is int and -(2**31) <= code < 2**31 else None
    try:
        rendered = [
            part if isinstance(part, str) else json.dumps(part, sort_keys=True, default=str)
            for part in parts if part is not None
        ]
    except (ValueError, RecursionError):
        return Outcome(RPC_OR_TRANSPORT, message="malformed JSON-RPC error")
    raw_text = " ".join(filter(None, rendered))
    text = redact(raw_text, rpc_url)
    primary = redact(rendered[0], rpc_url) if rendered else ""
    aa_codes = _AA_CODE.findall(primary) or _AA_CODE.findall(text)
    aa_code = aa_codes[0] if aa_codes else None
    rule_violation = code == OPCODE_VALIDATION_CODE or _RULE_VIOLATION.search(text) is not None
    gas_text = code != EXECUTION_REVERTED_CODE and (
        _VERIFICATION_GAS.search(text) or any(match[1] is None for match in _OUT_OF_GAS.finditer(text))
    )
    if _USEROP_SIZE.search(text):
        category = USEROP_SIZE_EXCEEDED
    elif _rejects_p256_precompile(text, rule_violation):
        category = PRECOMPILE_REJECTED
    elif gas_code := next((item for item in aa_codes if item in _GAS_AA_CODES), None):
        category = GAS_EXCEEDED
        aa_code = gas_code
    elif sig_code := next((item for item in aa_codes if item in _SIGNATURE_AA_CODES), None):
        category = SIGNATURE_ERROR
        aa_code = sig_code
    elif gas_text:
        category = GAS_EXCEEDED
    elif aa_code:
        category = AA_VALIDATION
    else:
        category = RPC_OR_TRANSPORT
    message = redact_and_truncate(raw_text, MESSAGE_LIMIT, rpc_url, strict=True)
    rule = "MAX_USEROP_SIZE" if category == USEROP_SIZE_EXCEEDED else None
    if rule is None and _LIM_060.search(text):
        rule = "LIM-060"
    return Outcome(category, aa_code=aa_code, error_code=code, message=message, rejection_rule=rule)


def _parse_quantity(value: Any) -> int | None:
    """Return a uint256 from a JSON number or a hex/decimal string."""
    if isinstance(value, str):
        try:
            value = int(value, 16) if value.lower().startswith("0x") else int(value)
        except ValueError:
            return None
    if type(value) is not int or value < 0 or value.bit_length() > 256:
        return None
    return value


def _hex_bytes(value: Any) -> int | None:
    if isinstance(value, str) and _HEX_BYTES.fullmatch(value):
        return (len(value) - 2) // 2
    return None


def _packed_length(operation: dict[str, Any], packed: str, address: str, data: str, overhead: int) -> int | None:
    if packed in operation:
        return _hex_bytes(operation[packed])
    if operation.get(address) is None:
        return 0 if operation.get(data) in (None, "0x") else None
    length = _hex_bytes(operation.get(data, "0x"))
    if _hex_bytes(operation[address]) != 20 or length is None:
        return None
    return overhead + length


def estimate_serialized_userop_bytes(operation: dict[str, Any]) -> int | None:
    """Size of abi.encode(PackedUserOperation) for v0.7, including dynamic padding.

    The outer tuple offset and the nine head slots take 320 B. The four
    dynamic fields each add a length word and their data rounded to 32 B.
    """
    lengths = (
        _packed_length(operation, "initCode", "factory", "factoryData", 20),
        _hex_bytes(operation.get("callData")),
        _packed_length(operation, "paymasterAndData", "paymaster", "paymasterData", 52),
        _hex_bytes(operation.get("signature")),
    )
    if any(length is None for length in lengths):
        return None
    return 320 + sum(32 + ((length + 31) // 32) * 32 for length in lengths if length is not None)


def operation_metrics(operation: dict[str, Any]) -> dict[str, Any]:
    size = estimate_serialized_userop_bytes(operation)
    account_gas = _parse_quantity(operation.get("verificationGasLimit"))
    paymaster_gas = _parse_quantity(operation.get("paymasterVerificationGasLimit"))
    if _hex_bytes(operation.get("accountGasLimits")) == 32:
        account_gas = int(operation["accountGasLimits"][2:34], 16)
    packed_paymaster = operation.get("paymasterAndData")
    if (_hex_bytes(packed_paymaster) or 0) >= 52:
        paymaster_gas = int(packed_paymaster[42:74], 16)
    limits = [gas for gas in (account_gas, paymaster_gas) if gas is not None]
    return {
        "serialized_bytes": size,
        "exceeds_erc7562_size_limit": None if size is None else size > MAX_USEROP_SIZE,
        "verification_gas_limit": account_gas,
        "paymaster_verification_gas_limit": paymaster_gas,
        "exceeds_lim060": None if not limits else max(limits) >= MAX_VERIFICATION_GAS,
    }


class PackedUserOperation(NamedTuple):
    sender: str
    nonce: int
    init_code: bytes
    call_data: bytes
    account_gas_limits: bytes
    pre_verification_gas: int
    gas_fees: bytes
    paymaster_and_data: bytes
    signature: bytes


def _data(value: Any, field: str, *, size: int | None = None) -> bytes:
    length = _hex_bytes(value)
    if length is None or (size is not None and length != size):
        raise ValueError(f"{field} must be valid hex bytes")
    return bytes.fromhex(value[2:])


def _uint(operation: dict[str, Any], field: str, size: int) -> int:
    value = _parse_quantity(operation.get(field))
    if value is None or value.bit_length() > size * 8:
        raise ValueError(f"{field} must fit in uint{size * 8}")
    return value


def _uint_pair(operation: dict[str, Any], high: str, low: str) -> bytes:
    return _uint(operation, high, 16).to_bytes(16, "big") + _uint(operation, low, 16).to_bytes(16, "big")


def _pack_pair(operation: dict[str, Any], packed: str, high: str, low: str) -> bytes:
    if packed in operation:
        return _data(operation[packed], packed, size=32)
    return _uint_pair(operation, high, low)


def _pack_userop(operation: dict[str, Any]) -> PackedUserOperation:
    sender = _data(operation.get("sender"), "sender", size=20)
    init_code = _data(operation.get("initCode", "0x"), "initCode")
    if "initCode" not in operation and operation.get("factory") is not None:
        init_code = _data(operation["factory"], "factory", size=20) + _data(
            operation.get("factoryData", "0x"), "factoryData",
        )
    elif "initCode" not in operation and operation.get("factoryData") not in (None, "0x"):
        raise ValueError("factoryData requires a factory")
    paymaster = _data(operation.get("paymasterAndData", "0x"), "paymasterAndData")
    if "paymasterAndData" not in operation and operation.get("paymaster") is not None:
        paymaster = _data(operation["paymaster"], "paymaster", size=20) + _uint_pair(
            operation, "paymasterVerificationGasLimit", "paymasterPostOpGasLimit",
        ) + _data(operation.get("paymasterData", "0x"), "paymasterData")
    elif "paymasterAndData" not in operation and (
        operation.get("paymasterData") not in (None, "0x")
        or operation.get("paymasterVerificationGasLimit") is not None
        or operation.get("paymasterPostOpGasLimit") is not None
    ):
        raise ValueError("paymaster fields require a paymaster")
    signature = _data(operation.get("signature"), "signature")
    if not signature:
        raise ValueError("a signed operation requires non-empty signature bytes")
    return PackedUserOperation(
        "0x" + sender.hex(), _uint(operation, "nonce", 32), init_code, _data(operation.get("callData"), "callData"),
        _pack_pair(operation, "accountGasLimits", "verificationGasLimit", "callGasLimit"),
        _uint(operation, "preVerificationGas", 32),
        _pack_pair(operation, "gasFees", "maxPriorityFeePerGas", "maxFeePerGas"),
        paymaster, signature,
    )


def _userop_hash(operation: PackedUserOperation, chain_id: int, entrypoint: str) -> str:
    inner = keccak(encode(_USEROP_HASH_TYPES, (
        operation.sender, operation.nonce, keccak(operation.init_code), keccak(operation.call_data),
        operation.account_gas_limits, operation.pre_verification_gas, operation.gas_fees,
        keccak(operation.paymaster_and_data),
    )))
    return "0x" + keccak(encode(("bytes32", "address", "uint256"), (inner, entrypoint, chain_id))).hex()


def _packed_metrics(operation: PackedUserOperation) -> dict[str, Any]:
    return operation_metrics({
        field: "0x" + value.hex()
        for field, value in (
            ("initCode", operation.init_code), ("callData", operation.call_data),
            ("accountGasLimits", operation.account_gas_limits),
            ("paymasterAndData", operation.paymaster_and_data), ("signature", operation.signature),
        )
    })


def verify_userop_inclusion(
    evidence: Any, identifier: str, chain_id: int, entrypoint: str,
) -> dict[str, Any]:
    """Recheck the measured operation against the EntryPoint v0.7 bundle input."""
    if not isinstance(evidence, dict):
        raise ValueError("UserOperation inclusion requires operation and transaction input bytes")
    status = _parse_quantity(evidence.get("transaction_status"))
    if status != 1:
        raise ValueError("transaction status must be successful for UserOperation inclusion")
    encoded_op = _data(evidence.get("packed_userop"), "packed UserOperation")
    tx_input = _data(evidence.get("transaction_input"), "transaction input")
    try:
        operation = PackedUserOperation(*decode((_PACKED_USEROP_ABI,), encoded_op)[0])
        selector, args = tx_input[:4], tx_input[4:]
        if selector == _HANDLE_OPS:
            operations, _ = decode(_HANDLE_OPS_ABI, args)
        elif selector == _HANDLE_AGGREGATED_OPS:
            groups, _ = decode(_HANDLE_AGGREGATED_OPS_ABI, args)
            operations = (op for group, _, _ in groups for op in group)
        else:
            raise ValueError("transaction input is not an EntryPoint v0.7 bundle")
    except DecodingError:
        raise ValueError("invalid ABI encoding in UserOperation inclusion evidence") from None
    if not operation.signature or encode((_PACKED_USEROP_ABI,), (operation,)) != encoded_op:
        raise ValueError("invalid packed signed UserOperation encoding")
    if _userop_hash(operation, chain_id, entrypoint) != identifier.lower():
        raise ValueError("UserOperation hash does not match the measured operation")
    if "sender" in evidence and evidence["sender"] != operation.sender:
        raise ValueError("receipt sender does not match the measured operation")
    if "nonce" in evidence and _parse_quantity(evidence["nonce"]) != operation.nonce:
        raise ValueError("receipt nonce does not match the measured operation")
    matches = [op[-1] for op in operations if op[:-1] == operation[:-1]]
    if matches != [operation.signature]:
        raise ValueError("transaction input does not contain exactly one matching operation and signature")
    return _packed_metrics(operation)


def classify_estimate_response(response: Any, *, rpc_url: str = "") -> Outcome:
    """Classify one `eth_estimateUserOperationGas` response object."""
    if failure := _rpc_outcome(response, rpc_url):
        return failure
    result = response["result"]
    gas = _parse_quantity(result.get("verificationGasLimit")) if isinstance(result, dict) else None
    if gas is None:
        return Outcome(RPC_OR_TRANSPORT, message="result has no numeric verificationGasLimit")
    return Outcome(ACCEPTED, verification_gas_limit=gas)


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Refuses every redirect: the request body and the URL's API key never leave the probed origin."""

    def redirect_request(self, req: Any, fp: Any, code: int, msg: str, headers: Any, newurl: str) -> None:
        raise urllib.error.HTTPError(req.full_url, code, "redirect rejected", headers, fp)


def _parse_body(raw: bytes) -> Any:
    """Return the JSON value of a response body; raise TransportError if it is oversized or not JSON."""
    if len(raw) > MAX_RESPONSE_BYTES:
        raise TransportError(f"the response body exceeds {MAX_RESPONSE_BYTES} bytes")
    try:
        return json.loads(raw.decode("utf-8"))
    except (ValueError, RecursionError) as exc:
        raise TransportError("the response body is not JSON") from exc


def http_transport(
    rpc_url: str, *, timeout: float = HTTP_TIMEOUT_SECONDS, allow_insecure_rpc: bool = False
) -> Transport:
    """Return a transport that posts JSON-RPC calls to an `https://` URL.

    A plain `http://` URL is accepted only with `allow_insecure_rpc`; any other URL raises ValueError, whose text
    never echoes the URL. Redirects are refused, at most MAX_RESPONSE_BYTES of a body are read, and every failure is
    raised as a TransportError whose text is free of any URL.
    """
    validate_rpc_url(rpc_url, allow_insecure_http=allow_insecure_rpc)
    opener = urllib.request.build_opener(_NoRedirectHandler)

    def call(method: str, params: list[Any]) -> dict[str, Any]:
        body = json.dumps({"jsonrpc": "2.0", "id": 1, "method": method, "params": params}).encode()
        headers = {"Content-Type": "application/json", "User-Agent": "erc4337-bundler-probe"}
        request = urllib.request.Request(rpc_url, data=body, headers=headers)
        status: int | None = None
        try:
            try:
                with opener.open(request, timeout=timeout) as response:
                    raw = response.read(MAX_RESPONSE_BYTES + 1)
            except urllib.error.HTTPError as exc:
                # Bundlers may send the JSON-RPC error with a non-2xx status.
                try:
                    status, raw = exc.code, exc.read(MAX_RESPONSE_BYTES + 1)
                finally:
                    exc.close()
        except (urllib.error.URLError, http.client.HTTPException, TimeoutError, OSError) as exc:
            reason = getattr(exc, "reason", None)
            detail = type(exc).__name__ if reason is None else str(reason) or type(reason).__name__
            raise TransportError(redact_and_truncate(detail, MESSAGE_LIMIT, rpc_url, strict=True)) from None
        if status is not None:
            if 300 <= status < 400:
                raise TransportError(f"HTTP {status}: redirect rejected")
            try:
                decoded = _parse_body(raw)
            except TransportError:
                decoded = None
            if isinstance(decoded, dict) and isinstance(decoded.get("error"), dict):
                return decoded
            raise TransportError(f"HTTP {status}")
        decoded = _parse_body(raw)
        if not isinstance(decoded, dict):
            raise TransportError("the response is not a JSON-RPC object")
        return decoded

    return call


def _safe_call(transport: Transport, method: str, params: list[Any], rpc_url: str = "") -> Any:
    """Return the response of one call, or the Outcome of a failed transport."""
    try:
        return transport(method, params)
    except (TransportError, http.client.HTTPException, OSError, ValueError, RecursionError) as exc:
        detail = redact_and_truncate(str(exc), MESSAGE_LIMIT - len("transport failure: "), rpc_url, strict=True)
        return Outcome(RPC_OR_TRANSPORT, message=f"transport failure: {detail}")


def _supported_entrypoints(transport: Transport, rpc_url: str = "") -> list[str] | Outcome:
    """Return the EntryPoint addresses or the failure of the discovery call."""
    response = _safe_call(transport, ENTRYPOINTS_METHOD, [], rpc_url)
    if failure := _rpc_outcome(response, rpc_url):
        return failure
    result = response["result"]
    if not isinstance(result, list) or not all(
        isinstance(entry, str) and _ADDRESS.fullmatch(entry) for entry in result
    ):
        return Outcome(RPC_OR_TRANSPORT, message=f"{ENTRYPOINTS_METHOD} did not return a list of addresses")
    return result


def _rpc_outcome(response: Any, rpc_url: str) -> Outcome | None:
    if isinstance(response, Outcome):
        return response
    if isinstance(response, dict):
        error = response.get("error")
        if "result" not in response and isinstance(error, dict):
            return classify_bundler_error(error, rpc_url=rpc_url)
        if "result" in response and error is None:
            return None
    return Outcome(RPC_OR_TRANSPORT, message="malformed JSON-RPC response")


def bundler_verdict(outcome: Outcome) -> str | None:
    if outcome.category == ACCEPTED:
        return ACCEPTED
    if outcome.category != RPC_OR_TRANSPORT or outcome.rejection_rule or (
        outcome.error_code is not None and -32599 <= outcome.error_code <= -32500
    ):
        return "rejected"
    return None


def _rejection_reason(outcome: Outcome) -> str:
    if outcome.rejection_rule:
        return outcome.rejection_rule
    if outcome.category == PRECOMPILE_REJECTED:
        return outcome.category
    return outcome.aa_code or outcome.category


def _checked_chain(call: Transport, rpc_url: str, expected: int | None) -> int | None:
    if expected is None:
        return None
    response = _safe_call(call, CHAIN_ID_METHOD, [], rpc_url)
    if failure := _rpc_outcome(response, rpc_url):
        raise TransportError(failure.message or "chain ID lookup failed")
    actual = _parse_quantity(response["result"])
    if actual is None:
        raise TransportError(f"{CHAIN_ID_METHOD} returned no numeric chain ID")
    if actual != expected:
        raise ValueError("RPC chain ID does not match the requested chain ID")
    return expected


def is_hash(value: Any) -> bool:
    return isinstance(value, str) and _HASH.fullmatch(value) is not None


def _read_receipt(
    result: ProfileResult, call: Transport, rpc_url: str, chain_id: int, operation: PackedUserOperation | None = None,
) -> ProfileResult:
    native = operation is None
    method = TX_RECEIPT_METHOD if native else USEROP_RECEIPT_METHOD
    identifier = result.transaction_hash if native else result.userop_hash
    response = _safe_call(call, method, [identifier], rpc_url)
    if failure := _rpc_outcome(response, rpc_url):
        return replace(result, receipt_error=failure.message or "receipt lookup failed")
    value = response["result"]
    if value is None:
        return result
    receipt = value if native else value.get("receipt") if isinstance(value, dict) else None
    if not isinstance(receipt, dict) or (
        not native and (not is_hash(value.get("userOpHash")) or value["userOpHash"].lower() != identifier)
    ):
        return replace(result, receipt_error="receipt does not match the requested hash")
    tx_hash = receipt.get("transactionHash")
    block_number = _parse_quantity(receipt.get("blockNumber"))
    gas = _parse_quantity(receipt.get("gasUsed") if native else value.get("actualGasUsed"))
    status = _parse_quantity(receipt.get("status"))
    if (
        not is_hash(tx_hash) or (native and tx_hash.lower() != identifier)
        or block_number is None or gas is None or status not in (0, 1)
        or (not native and type(value.get("success")) is not bool)
    ):
        return replace(result, receipt_error="receipt is missing inclusion evidence")
    evidence = None
    if operation is not None:
        try:
            evidence = _read_userop_evidence(
                call, rpc_url, operation, value, tx_hash, block_number, status,
            )
            verify_userop_inclusion(evidence, identifier, chain_id, ENTRYPOINT_V07)
        except ValueError as exc:
            return replace(result, receipt_error=redact_and_truncate(str(exc), MESSAGE_LIMIT, rpc_url, strict=True))
    fee = None
    if CHAIN_IDS[chain_id] == "base":
        fee = _parse_quantity(receipt.get("l1Fee"))
    elif CHAIN_IDS[chain_id] == "arbitrum":
        l1_gas = _parse_quantity(receipt.get("gasUsedForL1"))
        gas_price = _parse_quantity(receipt.get("effectiveGasPrice"))
        if l1_gas is not None and gas_price is not None:
            fee = l1_gas * gas_price
    return replace(
        result, transaction_hash=tx_hash.lower(), block_number=block_number,
        onchain_inclusion_gas=gas, l1_data_fee_wei=fee,
        onchain_success=bool(status) if native else value["success"],
        userop_evidence=evidence,
    )


def _read_userop_evidence(
    call: Transport, rpc_url: str, operation: PackedUserOperation, receipt: dict[str, Any],
    tx_hash: str, block_number: int, status: int,
) -> dict[str, Any]:
    if status != 1:
        raise ValueError("transaction status must be successful for UserOperation inclusion")
    if "entryPoint" in receipt and str(receipt["entryPoint"]).lower() != ENTRYPOINT_V07.lower():
        raise ValueError("receipt does not match EntryPoint v0.7")
    response = _safe_call(call, TX_METHOD, [tx_hash.lower()], rpc_url)
    if failure := _rpc_outcome(response, rpc_url):
        raise ValueError(failure.message or "transaction lookup failed")
    tx = response["result"]
    block_hash = receipt["receipt"].get("blockHash")
    if (
        not isinstance(tx, dict) or str(tx.get("hash")).lower() != tx_hash.lower()
        or str(tx.get("to")).lower() != ENTRYPOINT_V07.lower()
        or _parse_quantity(tx.get("blockNumber")) != block_number
        or (block_hash is not None and (
            not is_hash(block_hash) or str(tx.get("blockHash")).lower() != block_hash.lower()
        ))
    ):
        raise ValueError("transaction lookup did not match the EntryPoint v0.7 receipt")
    evidence = {
        "packed_userop": "0x" + encode((_PACKED_USEROP_ABI,), (operation,)).hex(),
        "transaction_input": tx.get("input"),
        "transaction_status": status,
    }
    if "sender" in receipt:
        evidence["sender"] = "0x" + _data(receipt["sender"], "receipt sender", size=20).hex()
    if "nonce" in receipt:
        evidence["nonce"] = _parse_quantity(receipt["nonce"])
    return evidence


def _submit_operation(
    result: ProfileResult, operation: dict[str, Any], packed: PackedUserOperation,
    call: Transport, rpc_url: str, chain_id: int,
) -> ProfileResult:
    expected_hash = _userop_hash(packed, chain_id, ENTRYPOINT_V07)
    response = _safe_call(call, SEND_METHOD, [operation, ENTRYPOINT_V07], rpc_url)
    if failure := _rpc_outcome(response, rpc_url):
        verdict = bundler_verdict(failure)
        return replace(
            result, submission_outcome=failure,
            rejection_reason=_rejection_reason(failure) if verdict == "rejected" else result.rejection_reason,
        )
    op_hash = response["result"]
    if not is_hash(op_hash):
        failure = Outcome(RPC_OR_TRANSPORT, message=f"{SEND_METHOD} returned no valid UserOperation hash")
        return replace(result, submission_outcome=failure)
    if op_hash.lower() != expected_hash:
        failure = Outcome(RPC_OR_TRANSPORT, message="submission hash does not match the measured operation")
        return replace(result, submission_outcome=failure)
    result = replace(result, submission_outcome=Outcome(ACCEPTED), userop_hash=expected_hash)
    return _read_receipt(result, call, rpc_url, chain_id, packed)


def _estimate_native(transaction: dict[str, Any], call: Transport, rpc_url: str) -> ProfileResult:
    response = _safe_call(call, NATIVE_ESTIMATE_METHOD, [transaction, "latest"], rpc_url)
    failure = _rpc_outcome(response, rpc_url)
    gas = None
    if failure is None:
        gas = _parse_quantity(response["result"])
        if gas is None:
            failure = Outcome(RPC_OR_TRANSPORT, message="result has no numeric gas estimate")
    outcome = failure if failure is not None else Outcome(ACCEPTED)
    verdict = bundler_verdict(outcome)
    error = response.get("error") if isinstance(response, dict) and "result" not in response else None
    message = error.get("message") if isinstance(error, dict) else None
    if failure and (
        failure.error_code in (3, EXECUTION_REVERTED_CODE)
        or (isinstance(message, str) and "execution reverted" in redact(message, rpc_url).lower())
    ):
        verdict = "rejected"
    return ProfileResult(
        "native", "estimate", outcome, simulation_verdict=verdict,
        simulation_method=NATIVE_ESTIMATE_METHOD, native_estimate_gas=gas,
        rejection_reason=_rejection_reason(outcome) if verdict == "rejected" else None,
    )


def probe_bundler(
    rpc_url: str,
    profiles: Iterable[str],
    *,
    transport: Transport | None = None,
    custom_operations: Sequence[tuple[str, str, dict[str, Any]]] | None = None,
    allow_insecure_rpc: bool = False,
    chain_id: int | None = None,
    submit: bool = False,
    userop_hash: str | None = None,
    transaction_hash: str | None = None,
    native_transaction: dict[str, Any] | None = None,
) -> ProbeReport:
    """Probe one bundler; with `transport` given, no socket is opened and `rpc_url` only drives the redaction.

    Without `transport`, `rpc_url` must be `https://`, or plain `http://` with `allow_insecure_rpc`. Without
    `custom_operations` the unsigned placeholder operation of every profile and phase is estimated: that probes the
    EntryPoint v0.7 wire and the classification of the bundler's errors. With `custom_operations`, a non-empty
    sequence of `(profile, phase, operation)`, those operations are estimated instead and `profiles` is not read:
    real signed UserOperations of a deployed or counterfactual account reach its signature validation.
    """
    if chain_id is not None and (type(chain_id) is not int or chain_id not in CHAIN_IDS):
        raise ValueError("unsupported chain ID")
    native = transaction_hash is not None or native_transaction is not None
    modes = (submit, userop_hash is not None, transaction_hash is not None, native_transaction is not None)
    if sum(modes) > 1:
        raise ValueError("select only one submission, native estimation, or receipt mode")
    if submit or userop_hash is not None:
        if custom_operations is None:
            raise ValueError("submission and UserOperation receipt lookup require --ops-json")
    if any(modes):
        if chain_id is None:
            raise ValueError("submission, native estimation, and receipt lookup require --chain-id")
    for identifier in (userop_hash, transaction_hash):
        if identifier is not None and not is_hash(identifier):
            raise ValueError("invalid receipt lookup hash")
    # Validate custom input before opening a socket.
    operations = [] if native else _planned_operations(profiles, custom_operations)
    if userop_hash and len(operations) != 1:
        raise ValueError("UserOperation receipt lookup requires exactly one operation")
    if native and custom_operations is not None:
        raise ValueError("native probes do not take --ops-json")
    if native_transaction is not None and (not isinstance(native_transaction, dict) or not native_transaction):
        raise ValueError("native estimation requires a non-empty transaction object")
    packed_operations = [_pack_userop(op) for _, _, op in operations] if submit or userop_hash else []
    call = transport if transport is not None else http_transport(rpc_url, allow_insecure_rpc=allow_insecure_rpc)
    checked_chain_id = _checked_chain(call, rpc_url, chain_id)
    kind = "signed" if custom_operations is not None else "placeholder"
    if native_transaction is not None:
        result = _estimate_native(native_transaction, call, rpc_url)
        return ProbeReport(False, [], results=[result], chain_id=checked_chain_id, operation_kind="native")
    if transaction_hash:
        result = ProfileResult("native", "receipt", Outcome(ACCEPTED), transaction_hash=transaction_hash.lower())
        result = _read_receipt(result, call, rpc_url, checked_chain_id)
        return ProbeReport(False, [], results=[result], chain_id=checked_chain_id, operation_kind="native")
    if userop_hash:
        name, phase, _ = operations[0]
        packed = packed_operations[0]
        expected_hash = _userop_hash(packed, checked_chain_id, ENTRYPOINT_V07)
        if expected_hash != userop_hash.lower():
            raise ValueError("lookup hash does not match the measured operation")
        result = ProfileResult(
            redact(name, rpc_url, strict=True), redact(phase, rpc_url, strict=True), Outcome(ACCEPTED),
            userop_hash=expected_hash, **_packed_metrics(packed),
        )
        result = _read_receipt(result, call, rpc_url, checked_chain_id, packed)
        return ProbeReport(False, [], results=[result], chain_id=checked_chain_id, operation_kind=kind)
    entrypoints = _supported_entrypoints(call, rpc_url)
    if isinstance(entrypoints, Outcome):
        code = "" if entrypoints.error_code is None else f" {entrypoints.error_code}"
        return ProbeReport(
            False, [], entrypoints.message or f"JSON-RPC error{code}",
            chain_id=checked_chain_id, operation_kind=kind, _entrypoint_rpc_failed=True,
        )
    supported = ENTRYPOINT_V07.lower() in {entry.lower() for entry in entrypoints}
    entrypoints = [redact(entry, rpc_url, strict=True) for entry in entrypoints]
    if not supported:
        return ProbeReport(
            False, entrypoints, _UNSUPPORTED_ENTRYPOINT_ERROR,
            chain_id=checked_chain_id, operation_kind=kind,
        )
    results = []
    for index, (name, phase, operation) in enumerate(operations):
        response = _safe_call(call, ESTIMATE_METHOD, [operation, ENTRYPOINT_V07], rpc_url)
        outcome = response if isinstance(response, Outcome) else classify_estimate_response(response, rpc_url=rpc_url)
        verdict = bundler_verdict(outcome)
        result = ProfileResult(
            redact(name, rpc_url, strict=True), redact(phase, rpc_url, strict=True), outcome,
            simulation_verdict=verdict,
            simulation_method=ESTIMATE_METHOD,
            rejection_reason=_rejection_reason(outcome) if verdict == "rejected" else None,
            **(_packed_metrics(packed_operations[index]) if submit else operation_metrics(operation)),
        )
        if submit:
            result = _submit_operation(result, operation, packed_operations[index], call, rpc_url, checked_chain_id)
        results.append(result)
    return ProbeReport(True, entrypoints, results=results, chain_id=checked_chain_id, operation_kind=kind)


def probe_failures(report: ProbeReport) -> list[str]:
    """Return one line per failure of `report`, empty only if EntryPoint v0.7 is served and every estimate accepted.

    A report without any estimation result fails as well: a probe that estimated nothing qualified nothing.
    """
    if not report.entrypoint_supported:
        return [f"entrypoint: {report.entrypoint_error or _UNSUPPORTED_ENTRYPOINT_ERROR}"]
    if not report.results:
        return ["no estimation was requested"]
    return [
        f"{result.profile}/{result.phase}: {result.outcome.category}"
        + (f" ({result.outcome.aa_code})" if result.outcome.aa_code else "")
        for result in report.results
        if result.outcome.category != ACCEPTED
    ]


def dry_run_payloads(
    profiles: Iterable[str],
    *,
    custom_operations: Sequence[tuple[str, str, dict[str, Any]]] | None = None,
    report_metrics: bool = False,
) -> list[dict[str, Any]]:
    """Return the estimation calls `probe_bundler` would send for the same arguments, in order."""
    payloads = [
        {"profile": name, "phase": phase, "method": ESTIMATE_METHOD, "params": [operation, ENTRYPOINT_V07]}
        for name, phase, operation in _planned_operations(profiles, custom_operations)
    ]
    if report_metrics:
        for payload in payloads:
            payload.update(operation_metrics(payload["params"][0]), measurement_origin="dry-run")
    return payloads


def _redact_payload(value: Any, rpc_url: str) -> Any:
    if isinstance(value, dict):
        return {redact(key, rpc_url, strict=True): _redact_payload(item, rpc_url) for key, item in value.items()}
    if isinstance(value, list):
        return [_redact_payload(item, rpc_url) for item in value]
    return redact(value, rpc_url, strict=True) if isinstance(value, str) else value


def _is_rpc_error_outcome(outcome: Outcome | None) -> bool:
    return outcome is not None and outcome.category != ACCEPTED and bundler_verdict(outcome) is None


def probe_exit_code(
    report: ProbeReport,
    *,
    submit: bool = False,
    receipt_lookup: bool = False,
    native_estimate: bool = False,
) -> int:
    """Return the CLI exit code distinguishing acceptance (0), bundler rejection (1), and RPC/transport error (3)."""
    if receipt_lookup:
        result = report.results[0]
        if result.receipt_error:
            return EXIT_RPC_ERROR
        if result.onchain_inclusion_gas is not None:
            return EXIT_OK
        return EXIT_BUNDLER_REJECTED
    if native_estimate:
        result = report.results[0]
        if result.simulation_verdict == ACCEPTED:
            return EXIT_OK
        return EXIT_RPC_ERROR if result.simulation_verdict is None else EXIT_BUNDLER_REJECTED
    if not report.entrypoint_supported:
        return EXIT_RPC_ERROR if report._entrypoint_rpc_failed else EXIT_BUNDLER_REJECTED
    if not report.results:
        return EXIT_BUNDLER_REJECTED
    has_rejection = False
    for result in report.results:
        if _is_rpc_error_outcome(result.outcome):
            return EXIT_RPC_ERROR
        if result.outcome.category != ACCEPTED:
            has_rejection = True
        if submit:
            if _is_rpc_error_outcome(result.submission_outcome) or result.receipt_error:
                return EXIT_RPC_ERROR
            if result.bundler_admission != ACCEPTED:
                has_rejection = True
    return EXIT_BUNDLER_REJECTED if has_rejection else EXIT_OK


def main(argv: list[str] | None = None) -> int:
    """Run the probe using the exit statuses listed in `--help`."""
    parser = argparse.ArgumentParser(
        prog="probe_bundler",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        exit_on_error=False,
        description=(
            "ERC-4337 v0.7 bundler acceptance probe. The built-in profiles send unsigned placeholder operations: "
            "they probe that EntryPoint v0.7 is reachable on the wire and how the bundler's errors are classified, "
            "not the account's signature validation. Pass --ops-json to estimate real signed UserOperations of a "
            "deployed or counterfactual account, which test the runtime 0x100 P-256 validation."
        ),
        epilog=(
            "exit codes:\n"
            f"  {EXIT_OK}  success (dry run, accepted probe, or receipt found)\n"
            f"  {EXIT_BUNDLER_REJECTED}  bundler rejection"
            ", native simulation revert, unsupported EntryPoint v0.7, or pending receipt lookup\n"
            f"  {EXIT_USAGE_ERROR}  usage or invalid input"
            " (--rpc-url, --ops-json, --native-call-json, chain mismatch)\n"
            f"  {EXIT_RPC_ERROR}  network, transport, or RPC error (including invalid receipt evidence)"
        ),
    )
    parser.add_argument("--rpc-url", help="bundler JSON-RPC endpoint; must be https:// unless --allow-insecure-rpc")
    parser.add_argument(
        "--allow-insecure-rpc",
        action="store_true",
        help="accept a plain http:// --rpc-url (a local bundler, say): the URL and every request travel unencrypted",
    )
    parser.add_argument("--json-out", help="also write the JSON document to this file")
    parser.add_argument("--dry-run", action="store_true", help="print the payloads that would be sent; send nothing")
    parser.add_argument("--report-metrics", action="store_true", help="add structural fields to dry-run payloads")
    parser.add_argument("--chain-id", type=int, choices=CHAIN_IDS, help="verify the RPC chain ID for a matrix run")
    receipt_mode = parser.add_mutually_exclusive_group()
    receipt_mode.add_argument(
        "--submit", action="store_true", help="submit the supplied signed operations after estimation"
    )
    receipt_mode.add_argument("--userop-hash", metavar="HASH", help="look up inclusion for one supplied UserOperation")
    receipt_mode.add_argument("--tx-hash", metavar="HASH", help="read a native transaction receipt from a chain RPC")
    receipt_mode.add_argument(
        "--native-call-json", type=Path, help="estimate a native transaction from a JSON call object"
    )
    parser.add_argument(
        "--ops-json",
        metavar="PATH",
        help=(
            "estimate the signed UserOperations of this JSON file instead of the built-in placeholder profiles: a "
            'list of {"profile", "phase", "operation"} objects, or {"operations": [...]}'
        ),
    )
    try:
        args, unknown = parser.parse_known_args(argv)
    except argparse.ArgumentError:
        parser.error("invalid arguments (see --help)")
    if unknown:
        parser.error("invalid arguments (see --help)")
    receipt_lookup = args.userop_hash is not None or args.tx_hash is not None
    if args.dry_run and (args.submit or receipt_lookup or args.native_call_json is not None):
        parser.error("--dry-run cannot be combined with submission, native estimation, or receipt lookup")
    if args.report_metrics and not args.dry_run:
        parser.error("--report-metrics is only needed with --dry-run")
    custom_operations: list[Operation] | None = None
    if args.ops_json is not None:
        try:
            # The string as given: `Path("")` is `.`, which would hide an empty path from the loader.
            custom_operations = load_custom_operations(args.ops_json)
        except ValueError as exc:
            parser.error(f"--ops-json: {exc}")
    status = EXIT_OK
    if args.dry_run:
        document: Any = dry_run_payloads(
            PROFILES, custom_operations=custom_operations, report_metrics=args.report_metrics
        )
        if args.rpc_url and custom_operations is not None:
            for payload in document:
                for key in ("profile", "phase"):
                    payload[key] = redact(payload[key], args.rpc_url, strict=True)
                payload["params"][0] = _redact_payload(payload["params"][0], args.rpc_url)
    elif not args.rpc_url:
        parser.error("--rpc-url is required unless --dry-run is given")
    else:
        try:
            # Checked here as well as by the transport: the URL is refused before anything is sent. The message
            # never echoes the URL.
            validate_rpc_url(args.rpc_url, allow_insecure_http=args.allow_insecure_rpc)
        except ValueError as exc:
            parser.error(f"--rpc-url: {exc}")
        try:
            live_options: dict[str, Any] = {}
            if args.chain_id is not None:
                live_options["chain_id"] = args.chain_id
            if args.submit:
                live_options["submit"] = True
            if args.userop_hash is not None:
                live_options["userop_hash"] = args.userop_hash
            if args.tx_hash is not None:
                live_options["transaction_hash"] = args.tx_hash
            if args.native_call_json is not None:
                try:
                    live_options["native_transaction"] = json.loads(args.native_call_json.read_text(encoding="utf-8"))
                except (OSError, ValueError, RecursionError):
                    parser.error("--native-call-json must be a readable JSON transaction object")
                if not live_options["native_transaction"] or not isinstance(live_options["native_transaction"], dict):
                    parser.error("--native-call-json must be a non-empty JSON transaction object")
            report = probe_bundler(
                args.rpc_url,
                PROFILES,
                custom_operations=custom_operations,
                allow_insecure_rpc=args.allow_insecure_rpc,
                **live_options,
            )
        except TransportError as exc:
            print(f"probe_bundler: FAILED {redact(str(exc), args.rpc_url, strict=True)}", file=sys.stderr)
            return EXIT_RPC_ERROR
        except ValueError as exc:
            parser.error(redact(str(exc), args.rpc_url, strict=True))
        document = report_document(report)
        if receipt_lookup:
            result = report.results[0]
            failures = [] if result.onchain_inclusion_gas is not None else [result.receipt_error or "receipt pending"]
        elif args.native_call_json is not None:
            result = report.results[0]
            failures = [] if result.simulation_verdict == ACCEPTED else [result.outcome.message or "estimation failed"]
        else:
            failures = probe_failures(report)
            if args.submit:
                failures.extend(
                    f"{result.profile}/{result.phase}: submission {result.bundler_admission or 'unconfirmed'}"
                    for result in report.results if result.bundler_admission != ACCEPTED
                )
                failures.extend(
                    f"{result.profile}/{result.phase}: {result.receipt_error}"
                    for result in report.results if result.receipt_error
                )
        for failure in failures:
            print(f"probe_bundler: FAILED {redact(failure, args.rpc_url, strict=True)}", file=sys.stderr)
        status = probe_exit_code(
            report,
            submit=args.submit,
            receipt_lookup=receipt_lookup,
            native_estimate=args.native_call_json is not None,
        )
    text = json.dumps(document, indent=2, sort_keys=True)
    print(text)
    if args.json_out:
        try:
            Path(args.json_out).write_text(text + "\n", encoding="utf-8")
        except (OSError, ValueError):
            parser.error("could not write --json-out")
    return status


if __name__ == "__main__":
    sys.exit(main())
