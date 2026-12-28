"""Exercise the classical validator bytecode check with synthetic EVM paths."""

import check_classical_validation as checker
import pytest

# Legacy compiler dispatcher with one selector, a revert fallback at 0x1d,
# and a JUMPDEST at 0x21 that begins the validator.
PREFIX = bytes.fromhex("60806040526004361061001d575f3560e01c8063")
DISPATCH_TAIL = bytes.fromhex("14610021575b5f5ffd5b")
BODY_PC = len(PREFIX) + 4 + len(DISPATCH_TAIL)
# SLOAD, SSTORE, STATICCALL, RETURN with their stack inputs.
CLEAN_BODY = bytes.fromhex("5f545f55 5f5f5f5f5f5ffa50 5f5ff3")


def runtime(body: bytes, selector: bytes = bytes.fromhex("97003203")) -> bytes:
    return PREFIX + selector + DISPATCH_TAIL + body


def test_clean_validator_follows_internal_call_and_return():
    return_pc = BODY_PC + 5
    helper_pc = return_pc + 1 + len(CLEAN_BODY)
    call = bytes([0x60, return_pc, 0x60, helper_pc, 0x56])
    helper = bytes.fromhex("5b80905056")  # JUMPDEST, DUP1, SWAP1, POP, JUMP
    code = runtime(call + b"\x5b" + CLEAN_BODY + helper)
    visited = checker.reachable(code)
    assert {return_pc, helper_pc, helper_pc - 1} <= visited
    assert 0x1D not in visited


def test_forbidden_bytes_in_push_data_are_ignored():
    code = runtime(bytes.fromhex("61425d50") + CLEAN_BODY)
    assert {BODY_PC + 1, BODY_PC + 2}.isdisjoint(checker.reachable(code))


@pytest.mark.parametrize(("opcode", "name"), [(0x42, "TIMESTAMP"), (0x5D, "TSTORE")])
@pytest.mark.parametrize("taken_branch", [False, True])
def test_forbidden_instruction_on_either_conditional_branch_fails(opcode, name, taken_branch):
    fallthrough = CLEAN_BODY if taken_branch else bytes([opcode, 0x00])
    taken = bytes([opcode, 0x00]) if taken_branch else CLEAN_BODY
    target = BODY_PC + 4 + len(fallthrough)
    condition = bytes([0x36, 0x60, target, 0x57])  # CALLDATASIZE, PUSH1 target, JUMPI
    with pytest.raises(ValueError, match=rf"{name} reachable"):
        checker.reachable(runtime(condition + fallthrough + b"\x5b" + taken))


@pytest.mark.parametrize(
    ("body", "error"),
    [
        pytest.param(b"\x36\x56", "unresolved jump", id="computed-target"),
        pytest.param(b"\x60\xff\x56", "unresolved jump", id="out-of-bounds-target"),
        pytest.param(bytes([0x60, BODY_PC + 4, 0x56, 0x60, 0x5B]) + CLEAN_BODY, "unresolved jump", id="push-data"),
        pytest.param(b"\x61\x00", "truncated PUSH", id="truncated-push"),
    ],
)
def test_malformed_validator_control_flow_fails(body, error):
    with pytest.raises(ValueError, match=error):
        checker.reachable(runtime(body))


@pytest.mark.parametrize(
    "code",
    [
        pytest.param(runtime(CLEAN_BODY, selector=bytes.fromhex("97003204")), id="changed-selector"),
        pytest.param(bytes.fromhex("608060405260043610610012575f3560e01c5b5f5ffd"), id="missing-selector"),
        pytest.param(PREFIX, id="truncated-dispatch"),
    ],
)
def test_changed_or_missing_selector_fails(code):
    with pytest.raises(ValueError, match="dispatch"):
        checker.reachable(code)


@pytest.mark.parametrize("target", [BODY_PC + 1, 0xFFFF], ids=["push-data", "out-of-bounds"])
def test_invalid_dispatch_jump_fails(target):
    code = bytearray(runtime(b"\x60\x5b" + CLEAN_BODY))
    target_field = len(PREFIX) + 4 + 2  # Skip the selector, EQ, and PUSH2.
    code[target_field : target_field + 2] = target.to_bytes(2, "big")
    with pytest.raises(ValueError, match="unexpected selector comparison"):
        checker.reachable(bytes(code))
